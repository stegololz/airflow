#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
from __future__ import annotations

import glob
import importlib.util
import posixpath
import warnings
from collections.abc import Sequence
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from airflow.exceptions import AirflowProviderDeprecationWarning
from airflow.providers.amazon.aws.fs.s3 import build_upload_storage_options, is_s3fs_installed
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.providers.amazon.aws.transfers.local_to_s3 import PREVIOUS_TRANSFER_REMOVAL
from airflow.providers.common.io.operators.file_transfer import FileTransferOperator
from airflow.providers.common.io.path_copy import resolve_filesystems
from airflow.providers.ssh.hooks.ssh import SSHHook

if TYPE_CHECKING:
    import paramiko

    from airflow.sdk import Context


SKIPPED_SAMPLE_SIZE = 10


def _has_sftp_filesystem() -> bool:
    """Whether ``sftp://`` paths can be opened: the sftp provider registers them, through ``sshfs``."""
    return (
        importlib.util.find_spec("sshfs") is not None
        and importlib.util.find_spec("airflow.providers.sftp") is not None
    )


class SFTPToS3Operator(FileTransferOperator):
    """
    Transfer files from an SFTP server to Amazon S3.

    .. warning::
        This operator is deprecated.
        Use :class:`~airflow.providers.common.io.operators.file_transfer.FileTransferOperator`
        with ``src="sftp:///<sftp_path>"`` and ``dst="s3://<s3_bucket>/<s3_key>"``; for several
        files, ``src`` is the directory with a trailing ``/`` and ``match_glob`` selects the files.
        This operator maps its arguments in ``prepare_transfer`` and runs ``FileTransferOperator``:
        ``replace`` becomes ``if_exists``, a string ``sftp_filenames`` becomes ``match_glob``, a list
        of ``sftp_filenames`` becomes ``match_names``, ``gzip`` becomes ``compression="gzip"``,
        ``sftp_remote_host`` becomes the ``host`` source storage option, and ``encrypt`` and
        ``acl_policy`` become ``destination_storage_options``. The file is streamed, whatever
        ``use_temp_file`` says. Until apache-airflow-providers-amazon 10.0.0, and with a
        deprecation warning, the operator keeps its previous transfer through ``SSHHook`` and
        ``S3Hook`` for what ``FileTransferOperator`` cannot do: ``s3_filenames``,
        ``fail_on_file_not_exist=False``, a relative ``sftp_path``, several files whose keys are
        not ``s3_key`` followed by the file name under a ``/``, and an environment without the sftp
        provider's ``sshfs`` extra or the amazon provider's ``s3fs`` extra.

    .. seealso::
        For more information on how to use this operator, take a look at the guide:
        :ref:`howto/operator:SFTPToS3Operator`

    :param sftp_conn_id: The sftp connection id. The name or identifier for
        establishing a connection to the SFTP server.
    :param sftp_remote_host: The remote host of the SFTP server. Overrides host in
        Connection.
    :param sftp_path: The sftp remote path. For a single file it must include the
        file path. For multiple files it is the directory path where the files are
        located.
    :param sftp_filenames: Only used if you want to move multiple files. You can pass
        a list with exact filenames present in the sftp path, or a prefix that all
        files must match. Use ``"*"`` to move all files within the sftp path.
    :param aws_conn_id: The Airflow connection used for AWS credentials.
        If this is None or empty then the default boto3 behaviour is used. If
        running Airflow in a distributed manner and aws_conn_id is None or
        empty, then default boto3 configuration would be used (and must be
        maintained on each worker node).
    :param s3_bucket: The targeted s3 bucket. This is the S3 bucket to where
        the file is uploaded.
    :param s3_key: The targeted s3 key. For a single file it must include the file
        path. For multiple files it must end with ``"/"``.
    :param s3_filenames: Only used if you want to move multiple files and name them
        differently from the originals on the SFTP server. It can be a list of
        filenames or a string prefix that replaces the sftp prefix.
    :param use_temp_file: If True, copies file first to local,
        if False streams file from SFTP to S3.
    :param fail_on_file_not_exist: If True, operator fails when file does not exist,
        if False, operator will not fail and skips transfer. Default is True.
    :param replace: If True, overwrite the S3 key if it already exists.
    :param encrypt: If True, the file will be encrypted on the server-side by S3.
    :param gzip: If True, the file will be compressed locally before upload.
    :param acl_policy: Canned ACL policy for the file being uploaded to S3.
    """

    template_fields: Sequence[str] = (
        "s3_key",
        "sftp_path",
        "s3_bucket",
        "sftp_filenames",
        "s3_filenames",
        "sftp_conn_id",
        "aws_conn_id",
        "source_conn_id",
    )

    def __init__(
        self,
        *,
        s3_bucket: str,
        s3_key: str,
        sftp_path: str,
        sftp_conn_id: str = "ssh_default",
        sftp_remote_host: str = "",
        sftp_filenames: str | list[str] | None = None,
        s3_filenames: str | list[str] | None = None,
        use_temp_file: bool = True,
        fail_on_file_not_exist: bool = True,
        replace: bool = False,
        encrypt: bool = False,
        gzip: bool = False,
        acl_policy: str | None = None,
        aws_conn_id: str = "aws_default",
        s3_conn_id: str | None = None,
        **kwargs,
    ) -> None:
        warnings.warn(
            "SFTPToS3Operator is deprecated. Use FileTransferOperator("
            'src="sftp:///<sftp_path>", dst="s3://<s3_bucket>/<s3_key>", source_conn_id=<sftp_conn_id>, '
            'dest_conn_id=<aws_conn_id>, if_exists="overwrite" if replace else "fail") from '
            "airflow.providers.common.io.operators.file_transfer instead. For several files, end src "
            'and dst with "/" and pass match_glob="<sftp_filenames>*", or match_names=<sftp_filenames> '
            'for a list; pass compression="gzip" for gzip, '
            'destination_storage_options={"ServerSideEncryption": "AES256", "ACL": <acl_policy>} '
            'for encrypt and acl_policy, and source_storage_options={"host": <sftp_remote_host>} '
            "for sftp_remote_host.",
            AirflowProviderDeprecationWarning,
            stacklevel=2,
        )
        # ``src`` and ``dst`` are set from the rendered fields in ``prepare_transfer``.
        super().__init__(src=sftp_path, dst=s3_key, **kwargs)
        if s3_conn_id is not None:
            warnings.warn(
                "The s3_conn_id parameter is deprecated. Use aws_conn_id instead.",
                AirflowProviderDeprecationWarning,
                stacklevel=2,
            )
            aws_conn_id = s3_conn_id
        self.sftp_conn_id = sftp_conn_id
        self.sftp_path = sftp_path
        self.sftp_remote_host = sftp_remote_host
        self.s3_bucket = s3_bucket
        self.s3_key = s3_key
        self.aws_conn_id = aws_conn_id
        self.sftp_filenames = sftp_filenames
        self.s3_filenames = s3_filenames
        self.use_temp_file = use_temp_file
        self.fail_on_file_not_exist = fail_on_file_not_exist
        self.replace = replace
        self.encrypt = encrypt
        self.gzip = gzip
        self.acl_policy = acl_policy

    @staticmethod
    def get_s3_key(s3_key: str) -> str:
        """Parse the correct format for S3 keys regardless of how the S3 url is passed."""
        parsed_s3_key = urlsplit(s3_key)
        return parsed_s3_key.path.lstrip("/")

    def _upload_to_s3(
        self,
        sftp_client: paramiko.SFTPClient,
        s3_hook: S3Hook,
        sftp_path: str,
        s3_key: str,
    ) -> None:
        try:
            sftp_client.stat(sftp_path)
        except FileNotFoundError:
            if self.fail_on_file_not_exist:
                raise
            self.log.info("File %s not found on SFTP server. Skipping transfer.", sftp_path)
            return

        if self.use_temp_file:
            with NamedTemporaryFile("w") as f:
                sftp_client.get(sftp_path, f.name)
                s3_hook.load_file(
                    filename=f.name,
                    key=s3_key,
                    bucket_name=self.s3_bucket,
                    replace=self.replace,
                    encrypt=self.encrypt,
                    gzip=self.gzip,
                    acl_policy=self.acl_policy,
                )
        else:
            extra_args: dict = {}
            if self.encrypt:
                extra_args["ServerSideEncryption"] = "AES256"
            if self.acl_policy:
                extra_args["ACL"] = self.acl_policy
            with sftp_client.file(sftp_path, mode="rb") as data:
                s3_hook.get_conn().upload_fileobj(
                    data, self.s3_bucket, s3_key, ExtraArgs=extra_args or None, Callback=self.log.info
                )

    def prepare_transfer(self, context: Context | None) -> None:
        """Map the rendered fields to the ``FileTransferOperator`` arguments."""
        self.s3_key = self.get_s3_key(self.s3_key)
        several = self._several_files() if self.sftp_filenames else None
        if reason := self._find_reason_for_previous_transfer(several):
            self.keep_previous_transfer(
                self._transfer_with_hooks, reason=reason, removal_release=PREVIOUS_TRANSFER_REMOVAL
            )
            return
        self.source_conn_id = self.sftp_conn_id
        self.dst_conn_id = self.aws_conn_id
        self.if_exists = "overwrite" if self.replace else "fail"
        # The previous streaming upload (use_temp_file=False) never compressed.
        self.compression = "gzip" if self.gzip and self.use_temp_file else None
        self.source_storage_options = {"host": self.sftp_remote_host} if self.sftp_remote_host else None
        self.destination_storage_options = (
            build_upload_storage_options(encrypt=self.encrypt, acl_policy=self.acl_policy) or None
        )
        if several is None:
            self.src = f"sftp://{self.sftp_path}"
            self.dst = f"s3://{self.s3_bucket}/{self.s3_key}"
            return
        directory, key_prefix, match_glob, match_names = several
        self.src = f"sftp://{directory}"
        self.dst = f"s3://{self.s3_bucket}/{key_prefix}"
        self.match_glob = match_glob
        self.match_names = match_names
        # The operator returned None for several files too, so it still pushes no XCom.
        self.do_xcom_push = False
        if context is not None and isinstance(self.sftp_filenames, str) and not self._source_exists():
            # listdir failed on a missing directory; a prefix copy would copy nothing.
            raise FileNotFoundError(f"SFTP directory {self.sftp_path} does not exist")

    def _several_files(self) -> tuple[str, str, str | None, list[str] | None] | None:
        """
        Return the source directory, key prefix, glob and names of a several-file transfer.

        The previous transfer read ``<sftp_path>/<file>`` for a string ``sftp_filenames`` and
        ``<sftp_path><file>`` for a list, and wrote ``<s3_key><file>``. That is a prefix copy only
        when every key is the key prefix (empty or ending in ``/``) followed by the file's path
        relative to the source directory. ``None`` when it is not.
        """
        if not self.sftp_path.startswith("/") or not self.sftp_filenames:
            return None
        if isinstance(self.sftp_filenames, str):
            directory = f"{self.sftp_path.rstrip('/')}/"
            relative = None
            match_glob: str | None = (
                "*" if self.sftp_filenames == "*" else f"{glob.escape(self.sftp_filenames)}*"
            )
            key_prefix = self.s3_key
        else:
            paths = [f"{self.sftp_path}{name}" for name in self.sftp_filenames]
            if any("//" in path for path in paths):
                return None
            common = posixpath.commonpath([posixpath.dirname(path) for path in paths])
            directory = f"{common.rstrip('/')}/"
            relative = [path[len(directory) :] for path in paths]
            keys = [f"{self.s3_key}{name}" for name in self.sftp_filenames]
            if not all(key.endswith(rel) for key, rel in zip(keys, relative)):
                return None
            prefixes = {key[: len(key) - len(rel)] for key, rel in zip(keys, relative)}
            if len(prefixes) != 1:
                return None
            key_prefix = prefixes.pop()
            match_glob = None
        if (key_prefix and not key_prefix.endswith("/")) or "//" in key_prefix:
            return None
        return directory, key_prefix, match_glob, relative

    def _find_reason_for_previous_transfer(
        self, several: tuple[str, str, str | None, list[str] | None] | None
    ) -> str | None:
        """Return why ``FileTransferOperator`` cannot run this transfer, or ``None`` when it can."""
        if not is_s3fs_installed():
            return (
                "The amazon provider's s3fs extra is not installed, which s3:// paths need "
                "(pip install 'apache-airflow-providers-amazon[s3fs]')"
            )
        if not _has_sftp_filesystem():
            return (
                "apache-airflow-providers-sftp with its sshfs extra is not installed, which sftp:// "
                "paths need (pip install 'apache-airflow-providers-sftp[sshfs]')"
            )
        if not self.sftp_path.startswith("/"):
            return (
                f"sftp_path={self.sftp_path!r} is relative: paramiko resolves it against the login "
                "directory, which an sftp:// path cannot name"
            )
        multi = bool(self.sftp_filenames)
        if not self.fail_on_file_not_exist and not isinstance(self.sftp_filenames, str):
            return "fail_on_file_not_exist=False has no FileTransferOperator equivalent"
        if (
            multi
            and self.s3_filenames
            and (isinstance(self.s3_filenames, str) or not isinstance(self.sftp_filenames, str))
        ):
            return "s3_filenames (renaming the files) has no FileTransferOperator equivalent"
        if multi and several is None:
            return (
                f"With sftp_filenames, the keys are s3_key={self.s3_key!r} followed by the file name, "
                "which FileTransferOperator can only write when s3_key ends with '/' (or is empty) "
                "and every file sits under one sftp_path directory"
            )
        return None

    def _source_exists(self) -> bool:
        src = self._get_path(self.src, self.source_conn_id)
        source_fs, _ = resolve_filesystems(src, src, source_storage_options=self.source_storage_options)
        return bool((source_fs or src.fs).exists(src.path))

    def _transfer_with_hooks(self, context: Context | None = None) -> None:
        # SSHHook will handle a None/"" sftp_remote_host
        ssh_hook = SSHHook(ssh_conn_id=self.sftp_conn_id, remote_host=self.sftp_remote_host)
        s3_hook = S3Hook(self.aws_conn_id)
        sftp_client = ssh_hook.get_conn().open_sftp()

        if self.sftp_filenames:
            if isinstance(self.sftp_filenames, str):
                self.log.info("Getting files in %s", self.sftp_path)
                list_dir = sftp_client.listdir(self.sftp_path)
                sftp_prefix: str = self.sftp_filenames
                if sftp_prefix == "*":
                    files = list_dir
                else:
                    files = [f for f in list_dir if f.startswith(sftp_prefix)]
                    dropped = [f for f in list_dir if sftp_prefix in f and not f.startswith(sftp_prefix)]
                    if dropped:
                        omitted = len(dropped) - SKIPPED_SAMPLE_SIZE
                        self.log.warning(
                            "%d file(s) contain %r but are not selected, because a string prefix "
                            "matches only at the start of the filename: %s%s",
                            len(dropped),
                            sftp_prefix,
                            dropped[:SKIPPED_SAMPLE_SIZE],
                            f" and {omitted} more" if omitted > 0 else "",
                        )

                for file in files:
                    self.log.info("Moving file %s", file)
                    if self.s3_filenames and isinstance(self.s3_filenames, str):
                        s3_filename = file.replace(sftp_prefix, self.s3_filenames, 1)
                    else:
                        s3_filename = file
                    self._upload_to_s3(
                        sftp_client,
                        s3_hook,
                        f"{self.sftp_path}/{file}",
                        f"{self.s3_key}{s3_filename}",
                    )
            else:
                if self.s3_filenames:
                    for sftp_file, s3_file in zip(self.sftp_filenames, self.s3_filenames):
                        self._upload_to_s3(
                            sftp_client,
                            s3_hook,
                            self.sftp_path + sftp_file,
                            self.s3_key + s3_file,
                        )
                else:
                    for sftp_file in self.sftp_filenames:
                        self._upload_to_s3(
                            sftp_client,
                            s3_hook,
                            self.sftp_path + sftp_file,
                            self.s3_key + sftp_file,
                        )
        else:
            self._upload_to_s3(sftp_client, s3_hook, self.sftp_path, self.s3_key)
