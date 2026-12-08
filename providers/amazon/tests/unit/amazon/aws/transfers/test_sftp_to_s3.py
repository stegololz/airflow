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

import warnings
from unittest import mock

import boto3
import pytest
from moto import mock_aws

from airflow.exceptions import AirflowProviderDeprecationWarning
from airflow.models import DAG
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.providers.amazon.aws.transfers.sftp_to_s3 import SFTPToS3Operator
from airflow.providers.common.compat.sdk import timezone
from airflow.providers.ssh.hooks.ssh import SSHHook
from airflow.providers.ssh.operators.ssh import SSHOperator

from tests_common.test_utils.config import conf_vars

pytestmark = pytest.mark.db_test

BUCKET = "test-bucket"
S3_KEY = "test/test_1_file.csv"
SFTP_PATH = "/tmp/remote_path.txt"
SFTP_CONN_ID = "ssh_default"
S3_CONN_ID = "aws_default"

SFTP_MOCK_FILE = "test_sftp_file.csv"
S3_MOCK_FILES = "test_1_file.csv"

TEST_DAG_ID = "unit_tests_sftp_tos3_op"
DEFAULT_DATE = timezone.datetime(2018, 1, 1)


def make_operator(**kwargs) -> SFTPToS3Operator:
    with pytest.warns(AirflowProviderDeprecationWarning, match="Use FileTransferOperator"):
        return SFTPToS3Operator(**kwargs)


def previous_transfer_warned():
    """The previous transfer runs behind a warning that names the release removing it."""
    return pytest.warns(
        AirflowProviderDeprecationWarning,
        match=r"runs its previous transfer\. That code path is removed in apache-airflow-providers-amazon 10\.0\.0",
    )


class TestSFTPToS3Operator:
    @pytest.fixture(autouse=True)
    def _ssh_default_allows_unknown_host(self, monkeypatch):
        """Let the bundled ``ssh_default`` connection reach the test SSH server.

        ``no_host_key_check`` now defaults to false, and ``ssh_default`` is a bare
        ``ssh://localhost`` with no extras, so the transfer operators -- which build
        their own ``SFTPHook`` from the conn id and cannot be handed a pre-configured
        hook -- would be refused by host key verification. Setting the extra here is
        exactly what a deployment relying on the old default has to do.
        """
        monkeypatch.setenv("AIRFLOW_CONN_SSH_DEFAULT", "ssh://localhost/?no_host_key_check=true")

    @pytest.fixture(autouse=True)
    def _transfer_with_hooks(self):
        """moto cannot serve s3fs (aiobotocore) in process, so these tests cover the previous transfer."""
        with mock.patch(
            "airflow.providers.amazon.aws.transfers.sftp_to_s3._has_sftp_filesystem",
            autospec=True,
            return_value=False,
        ):
            yield

    def setup_method(self):
        hook = SSHHook(ssh_conn_id="ssh_default")

        hook.no_host_key_check = True
        dag = DAG(
            f"{TEST_DAG_ID}test_schedule_dag_once",
            schedule="@once",
            start_date=DEFAULT_DATE,
        )

        self.hook = hook

        self.ssh_client = self.hook.get_conn()
        self.sftp_client = self.ssh_client.open_sftp()

        self.dag = dag
        self.s3_bucket = BUCKET
        self.sftp_path = SFTP_PATH
        self.s3_key = S3_KEY

    @pytest.mark.parametrize("use_temp_file", [True, False])
    @mock_aws
    @conf_vars({("core", "enable_xcom_pickling"): "True"})
    def test_sftp_to_s3_operation(self, use_temp_file):
        # Setting
        test_remote_file_content = (
            "This is remote file content \n which is also multiline "
            "another line here \n this is last line. EOF"
        )

        # create a test file remotely
        create_file_task = SSHOperator(
            task_id="test_create_file",
            ssh_hook=self.hook,
            command=f"echo '{test_remote_file_content}' > {self.sftp_path}",
            do_xcom_push=True,
            dag=self.dag,
        )
        assert create_file_task is not None
        create_file_task.execute(None)

        # Test for creation of s3 bucket
        s3_hook = S3Hook(aws_conn_id=None)
        conn = boto3.client("s3")
        conn.create_bucket(Bucket=self.s3_bucket)
        assert s3_hook.check_for_bucket(self.s3_bucket)

        # get remote file to local
        run_task = make_operator(
            s3_bucket=BUCKET,
            s3_key=S3_KEY,
            sftp_path=SFTP_PATH,
            sftp_conn_id=SFTP_CONN_ID,
            aws_conn_id=S3_CONN_ID,
            use_temp_file=use_temp_file,
            task_id="test_sftp_to_s3",
            dag=self.dag,
        )
        assert run_task is not None

        with previous_transfer_warned():
            run_task.execute(None)

        # Check if object was created in s3
        objects_in_dest_bucket = conn.list_objects(Bucket=self.s3_bucket, Prefix=self.s3_key)
        # there should be object found, and there should only be one object found
        assert len(objects_in_dest_bucket["Contents"]) == 1

        # the object found should be consistent with dest_key specified earlier
        assert objects_in_dest_bucket["Contents"][0]["Key"] == self.s3_key

        # Clean up after finishing with test
        conn.delete_object(Bucket=self.s3_bucket, Key=self.s3_key)
        conn.delete_bucket(Bucket=self.s3_bucket)
        assert not s3_hook.check_for_bucket(self.s3_bucket)

    @pytest.mark.parametrize("fail_on_file_not_exist", [True, False])
    @mock_aws
    @conf_vars({("core", "enable_xcom_pickling"): "True"})
    def test_sftp_to_s3_fail_on_file_not_exist(self, fail_on_file_not_exist):
        s3_hook = S3Hook(aws_conn_id=None)
        conn = boto3.client("s3")
        conn.create_bucket(Bucket=self.s3_bucket)
        assert s3_hook.check_for_bucket(self.s3_bucket)

        if fail_on_file_not_exist:
            with pytest.raises(FileNotFoundError), previous_transfer_warned():
                make_operator(
                    s3_bucket=self.s3_bucket,
                    s3_key=self.s3_key,
                    sftp_path="/tmp/wrong_path.txt",
                    sftp_conn_id=SFTP_CONN_ID,
                    aws_conn_id=S3_CONN_ID,
                    fail_on_file_not_exist=fail_on_file_not_exist,
                    task_id="test_sftp_to_s3",
                    dag=self.dag,
                ).execute(None)
        else:
            operator = make_operator(
                s3_bucket=self.s3_bucket,
                s3_key=self.s3_key,
                sftp_path=self.sftp_path,
                sftp_conn_id=SFTP_CONN_ID,
                aws_conn_id=S3_CONN_ID,
                fail_on_file_not_exist=fail_on_file_not_exist,
                task_id="test_sftp_to_s3",
                dag=self.dag,
            )
            with previous_transfer_warned():
                operator.execute(None)

        conn.delete_object(Bucket=self.s3_bucket, Key=self.s3_key)
        conn.delete_bucket(Bucket=self.s3_bucket)
        assert not s3_hook.check_for_bucket(self.s3_bucket)

    @mock_aws
    @conf_vars({("core", "enable_xcom_pickling"): "True"})
    def test_sftp_to_s3_sftp_remote_host(self):
        """Test that sftp_remote_host overrides the connection host when provided."""
        test_remote_file_content = (
            "This is remote file content for sftp_remote_host test \n which is also multiline "
            "another line here \n this is last line. EOF"
        )

        # Create a test file remotely
        create_file_task = SSHOperator(
            task_id="test_create_file_remote_host",
            ssh_hook=self.hook,
            command=f"echo '{test_remote_file_content}' > {self.sftp_path}",
            do_xcom_push=True,
            dag=self.dag,
        )
        assert create_file_task is not None
        create_file_task.execute(None)

        # Test for creation of s3 bucket
        s3_hook = S3Hook(aws_conn_id=None)
        conn = boto3.client("s3")
        conn.create_bucket(Bucket=self.s3_bucket)
        assert s3_hook.check_for_bucket(self.s3_bucket)

        # Execute with sftp_remote_host overriding the connection host to the same localhost
        run_task = make_operator(
            s3_bucket=BUCKET,
            s3_key=S3_KEY,
            sftp_path=SFTP_PATH,
            sftp_conn_id=SFTP_CONN_ID,
            sftp_remote_host="localhost",
            aws_conn_id=S3_CONN_ID,
            task_id="test_sftp_to_s3_remote_host",
            dag=self.dag,
        )
        assert run_task is not None

        with previous_transfer_warned():
            run_task.execute(None)

        # Check if object was created in s3
        objects_in_dest_bucket = conn.list_objects(Bucket=self.s3_bucket, Prefix=self.s3_key)
        assert len(objects_in_dest_bucket["Contents"]) == 1
        assert objects_in_dest_bucket["Contents"][0]["Key"] == self.s3_key

        # Clean up after finishing with test
        conn.delete_object(Bucket=self.s3_bucket, Key=self.s3_key)
        conn.delete_bucket(Bucket=self.s3_bucket)
        assert not s3_hook.check_for_bucket(self.s3_bucket)


class TestSFTPToS3OperatorInit:
    """Unit tests for SFTPToS3Operator.__init__ that do not require an SSH server."""

    def test_deprecation_warning_names_no_removal_version(self):
        with pytest.warns(AirflowProviderDeprecationWarning) as warning_records:
            SFTPToS3Operator(task_id="test_warning", s3_bucket=BUCKET, s3_key="key", sftp_path="/file.txt")

        assert len(warning_records) == 1
        message = str(warning_records[0].message)
        assert message.startswith("SFTPToS3Operator is deprecated. Use FileTransferOperator(")
        assert "removed" not in message

    @mock.patch.object(SFTPToS3Operator, "_upload_to_s3")
    @mock.patch("airflow.providers.amazon.aws.transfers.sftp_to_s3.SSHHook")
    @mock.patch("airflow.providers.amazon.aws.transfers.sftp_to_s3.S3Hook")
    def test_execute_prefix_matches_and_replaces_only_leading_prefix(
        self, mock_s3_hook_class, mock_ssh_hook_class, mock_upload_to_s3
    ):
        mock_s3_hook = mock_s3_hook_class.return_value
        sftp_client = mock_ssh_hook_class.return_value.get_conn.return_value.open_sftp.return_value
        sftp_client.listdir.return_value = ["pre_one.txt", "xpre_two.txt", "pre_again_pre_.txt"]
        operator = make_operator(
            task_id="test_prefix",
            s3_bucket=BUCKET,
            s3_key="destination/",
            sftp_path="/source",
            sftp_conn_id=SFTP_CONN_ID,
            sftp_filenames="pre_",
            s3_filenames="new_",
        )

        with mock.patch.object(operator.log, "warning") as mock_log_warning, previous_transfer_warned():
            operator.execute(None)

        assert mock_upload_to_s3.call_args_list == [
            mock.call(sftp_client, mock_s3_hook, "/source/pre_one.txt", "destination/new_one.txt"),
            mock.call(
                sftp_client,
                mock_s3_hook,
                "/source/pre_again_pre_.txt",
                "destination/new_again_pre_.txt",
            ),
        ]
        # The first warning is the previous-transfer notice itself.
        assert mock_log_warning.call_args_list[-1] == mock.call(mock.ANY, 1, "pre_", ["xpre_two.txt"], "")

    def test_s3_conn_id_deprecated(self):
        """s3_conn_id is a deprecated alias for aws_conn_id and must raise DeprecationWarning."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            op = SFTPToS3Operator(
                task_id="test_deprecated",
                s3_bucket=BUCKET,
                s3_key=S3_KEY,
                sftp_path=SFTP_PATH,
                sftp_conn_id=SFTP_CONN_ID,
                s3_conn_id="my_legacy_conn",
            )
        messages = [
            str(w.message) for w in caught if issubclass(w.category, AirflowProviderDeprecationWarning)
        ]
        assert len(messages) == 2
        assert "Use FileTransferOperator" in messages[0]
        assert "s3_conn_id" in messages[1]
        assert op.aws_conn_id == "my_legacy_conn"

    def test_aws_conn_id_default(self):
        """aws_conn_id defaults to 'aws_default' and only the operator itself is reported as deprecated."""
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            op = SFTPToS3Operator(
                task_id="test_default",
                s3_bucket=BUCKET,
                s3_key=S3_KEY,
                sftp_path=SFTP_PATH,
                sftp_conn_id=SFTP_CONN_ID,
            )
        messages = [
            str(w.message) for w in caught if issubclass(w.category, AirflowProviderDeprecationWarning)
        ]
        assert len(messages) == 1
        assert "Use FileTransferOperator" in messages[0]
        assert op.aws_conn_id == "aws_default"

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            ({}, {"replace": False, "encrypt": False, "gzip": False, "acl_policy": None}),
            (
                {"replace": True, "encrypt": True, "gzip": True, "acl_policy": "bucket-owner-full-control"},
                {
                    "replace": True,
                    "encrypt": True,
                    "gzip": True,
                    "acl_policy": "bucket-owner-full-control",
                },
            ),
        ],
    )
    def test_s3_upload_options(self, kwargs, expected):
        """replace/encrypt/gzip/acl_policy are stored and default to False/None."""
        op = make_operator(
            task_id="test_options",
            s3_bucket=BUCKET,
            s3_key=S3_KEY,
            sftp_path=SFTP_PATH,
            sftp_conn_id=SFTP_CONN_ID,
            **kwargs,
        )
        assert op.replace == expected["replace"]
        assert op.encrypt == expected["encrypt"]
        assert op.gzip == expected["gzip"]
        assert op.acl_policy == expected["acl_policy"]

    @pytest.mark.parametrize(
        ("sftp_filenames", "s3_filenames"),
        [
            (None, None),
            ("*", None),
            ("prefix_", "renamed_"),
            (["a.csv", "b.csv"], ["x.csv", "y.csv"]),
        ],
    )
    def test_multi_file_params(self, sftp_filenames, s3_filenames):
        """sftp_filenames and s3_filenames are stored correctly."""
        op = make_operator(
            task_id="test_multi",
            s3_bucket=BUCKET,
            s3_key=S3_KEY,
            sftp_path=SFTP_PATH,
            sftp_conn_id=SFTP_CONN_ID,
            sftp_filenames=sftp_filenames,
            s3_filenames=s3_filenames,
        )
        assert op.sftp_filenames == sftp_filenames
        assert op.s3_filenames == s3_filenames


@mock.patch(
    "airflow.providers.amazon.aws.transfers.sftp_to_s3._has_sftp_filesystem", autospec=True, return_value=True
)
class TestSFTPToS3OperatorRoutes:
    """Which transfer runs, and how the arguments reach ``FileTransferOperator``."""

    def test_execute_is_not_overridden(self, _):
        assert "execute" not in SFTPToS3Operator.__dict__

    @pytest.mark.parametrize(
        ("kwargs", "reason"),
        [
            pytest.param({}, None, id="single-file"),
            pytest.param({"sftp_filenames": "pre_", "s3_key": "dest/"}, None, id="prefix"),
            pytest.param({"gzip": True}, None, id="gzip"),
            pytest.param(
                {"sftp_filenames": ["a.csv"], "s3_key": "dest/", "sftp_path": "/in/"}, None, id="list"
            ),
            pytest.param(
                {"sftp_filenames": "pre_", "fail_on_file_not_exist": False, "s3_key": "dest/"},
                None,
                id="prefix-ignores-fail-on-file-not-exist",
            ),
            pytest.param(
                {"sftp_filenames": "pre_", "s3_filenames": "new_", "s3_key": "dest/"},
                "s3_filenames (renaming the files)",
                id="rename-prefix",
            ),
            pytest.param(
                {"sftp_filenames": ["a.csv"], "s3_filenames": ["b.csv"], "s3_key": "dest/"},
                "s3_filenames (renaming the files)",
                id="rename-list",
            ),
            pytest.param(
                {"fail_on_file_not_exist": False}, "fail_on_file_not_exist=False", id="skip-missing"
            ),
            pytest.param(
                {"sftp_path": "relative/file.csv"}, "sftp_path='relative/file.csv' is relative", id="relative"
            ),
            pytest.param(
                {"sftp_filenames": "*", "s3_key": "dest"}, "s3_key='dest' followed by", id="key-no-slash"
            ),
            pytest.param(
                {"sftp_filenames": ["a.csv"], "s3_key": "dest/pre_", "sftp_path": "/in/"},
                "s3_key='dest/pre_' followed by",
                id="list-key-no-slash",
            ),
        ],
    )
    def test_find_reason_for_previous_transfer(self, _, kwargs, reason):
        operator = make_operator(
            task_id="route",
            **{"s3_bucket": BUCKET, "s3_key": S3_KEY, "sftp_path": SFTP_PATH, **kwargs},
        )
        operator.s3_key = operator.get_s3_key(operator.s3_key)
        several = operator._several_files() if operator.sftp_filenames else None

        found = operator._find_reason_for_previous_transfer(several)

        if reason is None:
            assert found is None
        else:
            assert reason in found

    def test_find_reason_without_sftp_filesystem(self, mock_has_sftp_filesystem):
        mock_has_sftp_filesystem.return_value = False
        operator = make_operator(task_id="route", s3_bucket=BUCKET, s3_key=S3_KEY, sftp_path=SFTP_PATH)

        assert "sshfs" in operator._find_reason_for_previous_transfer(None)

    @mock.patch(
        "airflow.providers.amazon.aws.transfers.sftp_to_s3.is_s3fs_installed",
        autospec=True,
        return_value=False,
    )
    def test_find_reason_without_s3fs(self, _, __):
        operator = make_operator(task_id="route", s3_bucket=BUCKET, s3_key=S3_KEY, sftp_path=SFTP_PATH)

        assert "s3fs" in operator._find_reason_for_previous_transfer(None)

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            pytest.param(
                {},
                {
                    "src": f"sftp://{SFTP_PATH}",
                    "dst": f"s3://{BUCKET}/{S3_KEY}",
                    "match_glob": None,
                    "match_names": None,
                    "if_exists": "fail",
                    "compression": None,
                    "source_storage_options": None,
                    "destination_storage_options": None,
                    "do_xcom_push": True,
                },
                id="single-file",
            ),
            pytest.param(
                {"s3_key": f"s3://{BUCKET}/dest/", "sftp_path": "/source/", "sftp_filenames": "*"},
                {
                    "src": "sftp:///source/",
                    "dst": f"s3://{BUCKET}/dest/",
                    "match_glob": "*",
                    "do_xcom_push": False,
                },
                id="all-files",
            ),
            pytest.param(
                {"s3_key": "dest/", "sftp_path": "/source", "sftp_filenames": "pre[1]_"},
                {"src": "sftp:///source/", "match_glob": "pre[[]1]_*"},
                id="prefix-is-escaped",
            ),
            pytest.param(
                {"s3_key": "", "sftp_path": "/source", "sftp_filenames": "*"},
                {"dst": f"s3://{BUCKET}/"},
                id="bucket-root",
            ),
            pytest.param(
                {"s3_key": "dest/", "sftp_path": "/source/", "sftp_filenames": ["a.csv", "sub/b[1].csv"]},
                {
                    "src": "sftp:///source/",
                    "dst": f"s3://{BUCKET}/dest/",
                    "match_glob": None,
                    "match_names": ["a.csv", "sub/b[1].csv"],
                    "do_xcom_push": False,
                },
                id="list",
            ),
            pytest.param(
                {"s3_key": "dest", "sftp_path": "/source", "sftp_filenames": ["/a.csv", "/b.csv"]},
                {"src": "sftp:///source/", "dst": f"s3://{BUCKET}/dest/", "match_names": ["a.csv", "b.csv"]},
                id="list-names-with-leading-slash",
            ),
            pytest.param({"replace": True}, {"if_exists": "overwrite"}, id="replace"),
            pytest.param({"gzip": True}, {"compression": "gzip"}, id="gzip"),
            pytest.param(
                {"gzip": True, "use_temp_file": False},
                {"compression": None},
                id="gzip-was-ignored-when-streaming",
            ),
            pytest.param(
                {"sftp_remote_host": "other-host"},
                {"source_storage_options": {"host": "other-host"}},
                id="remote-host",
            ),
            pytest.param(
                {"encrypt": True, "acl_policy": "bucket-owner-full-control"},
                {
                    "destination_storage_options": {
                        "ServerSideEncryption": "AES256",
                        "ACL": "bucket-owner-full-control",
                    }
                },
                id="encrypt-and-acl",
            ),
        ],
    )
    def test_prepare_transfer_maps_the_arguments(self, _, kwargs, expected):
        operator = make_operator(
            task_id="route",
            **{
                "s3_bucket": BUCKET,
                "s3_key": S3_KEY,
                "sftp_path": SFTP_PATH,
                "sftp_conn_id": "my_sftp",
                "aws_conn_id": "my_aws",
                **kwargs,
            },
        )

        operator.prepare_transfer(None)
        operator.prepare_transfer(None)  # idempotent

        assert operator._previous_transfer is None
        assert operator.source_conn_id == "my_sftp"
        assert operator.dst_conn_id == "my_aws"
        assert {name: getattr(operator, name) for name in expected} == expected

    @mock.patch.object(SFTPToS3Operator, "_transfer_with_hooks", autospec=True)
    def test_execute_keeps_the_previous_transfer_with_a_named_warning(self, mock_transfer_with_hooks, _):
        operator = make_operator(
            task_id="route",
            s3_bucket=BUCKET,
            s3_key="dest/",
            sftp_path="/source",
            sftp_filenames="pre_",
            s3_filenames="new_",
        )

        with previous_transfer_warned() as records:
            assert operator.execute({}) is None

        assert "s3_filenames (renaming the files) has no FileTransferOperator equivalent" in str(
            records[0].message
        )
        mock_transfer_with_hooks.assert_called_once_with(operator, {})

    @pytest.mark.parametrize("source_exists", [True, False])
    @mock.patch.object(SFTPToS3Operator, "_source_exists", autospec=True)
    @mock.patch(
        "airflow.providers.common.io.operators.file_transfer.copy_prefix", autospec=True, return_value=[]
    )
    def test_execute_missing_directory_fails_before_the_copy(
        self, mock_copy_prefix, mock_source_exists, _, source_exists
    ):
        mock_source_exists.return_value = source_exists
        operator = make_operator(
            task_id="route", s3_bucket=BUCKET, s3_key="dest/", sftp_path="/source", sftp_filenames="*"
        )

        if source_exists:
            assert operator.execute({}) == []
            mock_copy_prefix.assert_called_once()
        else:
            with pytest.raises(FileNotFoundError, match="/source"):
                operator.execute({})
            mock_copy_prefix.assert_not_called()

    @mock.patch.object(SFTPToS3Operator, "_source_exists", autospec=True)
    def test_openlineage_does_not_check_the_directory(self, mock_source_exists, _):
        operator = make_operator(
            task_id="route", s3_bucket=BUCKET, s3_key="dest/", sftp_path="/source", sftp_filenames="*"
        )

        lineage = operator.get_openlineage_facets_on_start()

        mock_source_exists.assert_not_called()
        assert [(d.namespace, d.name) for d in lineage.outputs] == [(f"s3://{BUCKET}", "dest")]

    def test_openlineage_facets_on_start(self, _):
        operator = make_operator(task_id="route", s3_bucket=BUCKET, s3_key=S3_KEY, sftp_path=SFTP_PATH)

        lineage = operator.get_openlineage_facets_on_start()

        assert [(d.namespace, d.name) for d in lineage.outputs] == [(f"s3://{BUCKET}", S3_KEY)]

    def test_openlineage_facets_on_start_previous_transfer(self, _):
        operator = make_operator(
            task_id="route",
            s3_bucket=BUCKET,
            s3_key=S3_KEY,
            sftp_path=SFTP_PATH,
            fail_on_file_not_exist=False,
        )

        lineage = operator.get_openlineage_facets_on_start()

        assert lineage.inputs == []
        assert lineage.outputs == []
