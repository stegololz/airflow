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

import os
import warnings
from collections.abc import Sequence
from typing import TYPE_CHECKING

from airflow.exceptions import AirflowProviderDeprecationWarning
from airflow.providers.amazon.aws.fs.s3 import build_upload_storage_options, is_s3fs_installed
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.providers.common.io.operators.file_transfer import FileTransferOperator

if TYPE_CHECKING:
    from airflow.sdk import Context

#: The release of this provider that removes the previous transfers the AIP-132 wrappers keep for
#: arguments and environments that FileTransferOperator cannot serve yet.
PREVIOUS_TRANSFER_REMOVAL = "apache-airflow-providers-amazon 10.0.0"


class LocalFilesystemToS3Operator(FileTransferOperator):
    """
    Uploads a file from a local filesystem to Amazon S3.

    .. warning::
        This operator is deprecated.
        Use :class:`~airflow.providers.common.io.operators.file_transfer.FileTransferOperator`
        with ``src`` set to the local file and ``dst`` to ``s3://<bucket>/<key>``. This operator
        maps its arguments in ``prepare_transfer`` and runs ``FileTransferOperator``: ``replace``
        becomes ``if_exists``, ``gzip=True`` becomes ``compression="gzip"``, and ``encrypt``,
        ``acl_policy``, ``dest_s3_extra_args`` and ``verify`` become ``destination_storage_options``. Without the
        provider's ``s3fs`` extra, the upload still goes through ``S3Hook.load_file``, with a
        deprecation warning, until apache-airflow-providers-amazon 10.0.0.

    .. seealso::
        For more information on how to use this operator, take a look at the guide:
        :ref:`howto/operator:LocalFilesystemToS3Operator`

    :param filename: Path to the local file. Path can be either absolute
            (e.g. /path/to/file.ext) or relative (e.g. ../../foo/*/*.csv). (templated)
    :param dest_key: The key of the object to copy to. (templated)

        It can be either full s3:// style url or relative path from root level.

        When it's specified as a full s3:// url, please omit `dest_bucket`.
    :param dest_bucket: Name of the S3 bucket to where the object is copied. (templated)
    :param aws_conn_id: Connection id of the S3 connection to use
    :param verify: Whether or not to verify SSL certificates for S3 connection.
        By default SSL certificates are verified.

        You can provide the following values:

        - False: do not validate SSL certificates. SSL will still be used,
                 but SSL certificates will not be
                 verified.
        - path/to/cert/bundle.pem: A filename of the CA cert bundle to uses.
                 You can specify this argument if you want to use a different
                 CA cert bundle than the one used by botocore.
    :param replace: A flag to decide whether or not to overwrite the key
            if it already exists. If replace is False and the key exists, an
            error will be raised.
    :param encrypt: If True, the file will be encrypted on the server-side
        by S3 and will be stored in an encrypted form while at rest in S3.
    :param gzip: If True, the file will be compressed locally
    :param acl_policy: String specifying the canned ACL policy for the file being
        uploaded to the S3 bucket.
    :param dest_s3_extra_args: Optional extra arguments (e.g. ContentType, CacheControl,
        Metadata) passed to the S3Hook and on to S3 during the upload. Note that
        ``encrypt`` and ``acl_policy`` set ``ServerSideEncryption`` and ``ACL`` on top
        of these values, so they take precedence when both are provided.
    """

    template_fields: Sequence[str] = ("filename", "dest_key", "dest_bucket", "aws_conn_id", "source_conn_id")

    def __init__(
        self,
        *,
        filename: str,
        dest_key: str,
        dest_bucket: str | None = None,
        aws_conn_id: str | None = "aws_default",
        verify: str | bool | None = None,
        replace: bool = False,
        encrypt: bool = False,
        gzip: bool = False,
        acl_policy: str | None = None,
        dest_s3_extra_args: dict | None = None,
        **kwargs,
    ):
        warnings.warn(
            "LocalFilesystemToS3Operator is deprecated. Use FileTransferOperator("
            'src=<filename>, dst="s3://<dest_bucket>/<dest_key>", dest_conn_id=<aws_conn_id>, '
            'if_exists="overwrite" if replace else "fail", destination_storage_options='
            '{"ServerSideEncryption": "AES256", "ACL": <acl_policy>, "s3_additional_kwargs": '
            '<dest_s3_extra_args>, "verify": <verify>}) from '
            "airflow.providers.common.io.operators.file_transfer instead, leaving out the storage "
            'options you do not set. For gzip=True, pass compression="gzip".',
            AirflowProviderDeprecationWarning,
            stacklevel=2,
        )
        # ``src`` and ``dst`` are set from the rendered fields in ``prepare_transfer``.
        super().__init__(src=filename, dst=dest_key, dest_conn_id=aws_conn_id, **kwargs)

        self.filename = filename
        self.dest_key = dest_key
        self.dest_bucket = dest_bucket
        self.aws_conn_id = aws_conn_id
        self.verify = verify
        self.replace = replace
        self.encrypt = encrypt
        self.gzip = gzip
        self.acl_policy = acl_policy
        self.dest_s3_extra_args = dest_s3_extra_args or {}

    def prepare_transfer(self, context: Context | None) -> None:
        """Map the rendered fields to the ``FileTransferOperator`` arguments."""
        if not is_s3fs_installed():
            self.keep_previous_transfer(
                self._upload_with_hook,
                reason="The amazon provider's s3fs extra is not installed, which s3:// paths need "
                "(pip install 'apache-airflow-providers-amazon[s3fs]')",
                removal_release=PREVIOUS_TRANSFER_REMOVAL,
            )
            return
        s3_bucket, s3_key = S3Hook.get_s3_bucket_key(
            self.dest_bucket, self.dest_key, "dest_bucket", "dest_key"
        )
        self.src = f"file://{os.path.abspath(self.filename)}"
        self.dst = f"s3://{s3_bucket}/{s3_key}"
        self.dst_conn_id = self.aws_conn_id
        self.if_exists = "overwrite" if self.replace else "fail"
        self.compression = "gzip" if self.gzip else None
        options = build_upload_storage_options(encrypt=self.encrypt, acl_policy=self.acl_policy)
        if self.dest_s3_extra_args:
            # get_fs applies ``ServerSideEncryption`` and ``ACL`` on top of ``s3_additional_kwargs``,
            # so ``encrypt`` and ``acl_policy`` still take precedence, as in ``S3Hook.load_file``.
            options["s3_additional_kwargs"] = dict(self.dest_s3_extra_args)
        if self.verify is not None:
            options["verify"] = self.verify
        self.destination_storage_options = options or None

    def _upload_with_hook(self, context: Context) -> None:
        """Upload with ``S3Hook.load_file``, as before AIP-132."""
        s3_bucket, s3_key = S3Hook.get_s3_bucket_key(
            self.dest_bucket, self.dest_key, "dest_bucket", "dest_key"
        )
        S3Hook(
            aws_conn_id=self.aws_conn_id, verify=self.verify, extra_args=self.dest_s3_extra_args
        ).load_file(self.filename, s3_key, s3_bucket, self.replace, self.encrypt, self.gzip, self.acl_policy)
