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

import datetime
import gzip
import os
from unittest import mock

import boto3
import pytest
from moto import mock_aws

from airflow.exceptions import AirflowProviderDeprecationWarning
from airflow.models.dag import DAG
from airflow.providers.amazon.aws.fs.s3 import get_fs
from airflow.providers.amazon.aws.transfers.local_to_s3 import LocalFilesystemToS3Operator

CONFIG = {"verify": False, "replace": False, "encrypt": False, "gzip": False}


def make_operator(**kwargs) -> LocalFilesystemToS3Operator:
    with pytest.warns(AirflowProviderDeprecationWarning, match="Use FileTransferOperator"):
        return LocalFilesystemToS3Operator(task_id="local_to_s3", **kwargs)


class TestFileToS3Operator:
    def setup_method(self):
        args = {"owner": "airflow", "start_date": datetime.datetime(2017, 1, 1)}
        self.dag = DAG("test_dag_id", schedule=None, default_args=args)
        self.dest_key = "test/test1.csv"
        self.dest_bucket = "dummy"
        self.testfile1 = "/tmp/fake1.csv"
        with open(self.testfile1, "wb") as f:
            f.write(b"x" * 393216)

    def teardown_method(self):
        os.remove(self.testfile1)
        if os.path.exists(f"{self.testfile1}.gz"):
            os.remove(f"{self.testfile1}.gz")

    def test_init(self):
        operator = make_operator(
            dag=self.dag,
            filename=self.testfile1,
            dest_key=self.dest_key,
            dest_bucket=self.dest_bucket,
            **CONFIG,
        )
        assert operator.filename == self.testfile1
        assert operator.dest_key == self.dest_key
        assert operator.dest_bucket == self.dest_bucket
        assert operator.verify == CONFIG["verify"]
        assert operator.replace == CONFIG["replace"]
        assert operator.encrypt == CONFIG["encrypt"]
        assert operator.gzip == CONFIG["gzip"]

    def test_deprecation_warning_names_no_removal_version(self):
        with pytest.warns(AirflowProviderDeprecationWarning) as warning_records:
            LocalFilesystemToS3Operator(
                task_id="local_to_s3",
                filename=self.testfile1,
                dest_key=self.dest_key,
                dest_bucket=self.dest_bucket,
            )

        assert len(warning_records) == 1
        message = str(warning_records[0].message)
        assert message.startswith("LocalFilesystemToS3Operator is deprecated. Use FileTransferOperator(")
        assert "removed" not in message

    def test_execute_exception(self):
        operator = make_operator(
            dag=self.dag,
            filename=self.testfile1,
            dest_key=f"s3://dummy/{self.dest_key}",
            dest_bucket=self.dest_bucket,
            **CONFIG,
        )
        with pytest.raises(TypeError):
            operator.execute(None)

    def test_execute_is_not_overridden(self):
        assert "execute" not in LocalFilesystemToS3Operator.__dict__

    @pytest.mark.parametrize(
        ("dest_bucket", "dest_key"),
        [
            pytest.param("dummy", "test/test1.csv", id="bucket-and-key"),
            pytest.param(None, "s3://dummy/test/test1.csv", id="key-as-url"),
        ],
    )
    def test_prepare_transfer_maps_the_paths(self, dest_bucket, dest_key):
        operator = make_operator(
            dag=self.dag,
            filename=self.testfile1,
            dest_key=dest_key,
            dest_bucket=dest_bucket,
            aws_conn_id="my_aws",
        )

        operator.prepare_transfer(None)

        assert operator.src == f"file://{self.testfile1}"
        assert operator.dst == "s3://dummy/test/test1.csv"
        assert operator.dst_conn_id == "my_aws"
        assert operator.if_exists == "fail"
        assert operator.compression is None
        assert operator.destination_storage_options is None

    @pytest.mark.parametrize(
        ("kwargs", "expected"),
        [
            pytest.param({"replace": True}, {"if_exists": "overwrite"}, id="replace"),
            pytest.param(
                {"encrypt": True},
                {"destination_storage_options": {"ServerSideEncryption": "AES256"}},
                id="encrypt",
            ),
            pytest.param(
                {"acl_policy": "bucket-owner-full-control"},
                {"destination_storage_options": {"ACL": "bucket-owner-full-control"}},
                id="acl",
            ),
            pytest.param({"verify": False}, {"destination_storage_options": {"verify": False}}, id="verify"),
            pytest.param(
                {"dest_s3_extra_args": {"ContentType": "application/pdf"}},
                {"destination_storage_options": {"s3_additional_kwargs": {"ContentType": "application/pdf"}}},
                id="dest-s3-extra-args",
            ),
            pytest.param({"gzip": True}, {"compression": "gzip"}, id="gzip"),
        ],
    )
    def test_prepare_transfer_maps_upload_arguments(self, kwargs, expected):
        operator = make_operator(
            filename=self.testfile1, dest_key=self.dest_key, dest_bucket=self.dest_bucket, **kwargs
        )

        operator.prepare_transfer(None)

        assert {name: getattr(operator, name) for name in expected} == expected

    def test_encrypt_and_acl_policy_take_precedence_over_dest_s3_extra_args(self, monkeypatch):
        monkeypatch.setenv("AIRFLOW_CONN_AWS_DEFAULT", "aws://")
        operator = make_operator(
            filename=self.testfile1,
            dest_key=self.dest_key,
            dest_bucket=self.dest_bucket,
            encrypt=True,
            acl_policy="bucket-owner-full-control",
            dest_s3_extra_args={"ServerSideEncryption": "aws:kms", "ACL": "private"},
        )
        operator.prepare_transfer(None)

        fs = get_fs("aws_default", operator.destination_storage_options)

        assert fs.s3_additional_kwargs == {
            "ServerSideEncryption": "AES256",
            "ACL": "bucket-owner-full-control",
        }

    def test_prepare_transfer_is_idempotent(self):
        operator = make_operator(
            filename=self.testfile1, dest_key=f"s3://dummy/{self.dest_key}", gzip=True, replace=True
        )

        operator.prepare_transfer(None)
        first = (operator.src, operator.dst, operator.if_exists, operator.compression)
        operator.prepare_transfer({})

        assert (operator.src, operator.dst, operator.if_exists, operator.compression) == first

    @mock.patch("airflow.providers.common.io.operators.file_transfer.copy_object", autospec=True)
    @mock.patch(
        "airflow.providers.common.io.operators.file_transfer.FileTransferOperator._names_directory",
        autospec=True,
        return_value=False,
    )
    def test_execute_copies_with_gzip_compression(self, _, mock_copy_object):
        operator = make_operator(
            filename=self.testfile1,
            dest_key=self.dest_key,
            dest_bucket=self.dest_bucket,
            replace=True,
            gzip=True,
        )

        assert operator.execute(None) is None

        src, dst = mock_copy_object.call_args.args
        assert str(src) == f"file://{self.testfile1}"
        assert (dst.protocol, dst.bucket, dst.key) == ("s3", "dummy", "test/test1.csv")
        assert mock_copy_object.call_args.kwargs["compression"] == "gzip"

    @mock_aws
    @mock.patch(
        "airflow.providers.amazon.aws.transfers.local_to_s3.is_s3fs_installed",
        autospec=True,
        return_value=False,
    )
    @pytest.mark.parametrize("gzip_upload", [False, True])
    def test_execute_without_s3fs_keeps_the_previous_upload_with_a_named_warning(self, _, gzip_upload):
        conn = boto3.client("s3")
        conn.create_bucket(Bucket=self.dest_bucket)
        operator = make_operator(
            filename=self.testfile1,
            dest_key=self.dest_key,
            dest_bucket=self.dest_bucket,
            dest_s3_extra_args={"ContentType": "application/pdf"},
            **{**CONFIG, "gzip": gzip_upload},
        )

        with pytest.warns(AirflowProviderDeprecationWarning) as records:
            operator.execute(None)

        message = str(records[0].message)
        assert "s3fs extra is not installed" in message
        assert "removed in apache-airflow-providers-amazon 10.0.0" in message
        uploaded = conn.get_object(Bucket=self.dest_bucket, Key=self.dest_key)
        body = uploaded["Body"].read()
        assert (gzip.decompress(body) if gzip_upload else body) == b"x" * 393216
        assert uploaded["ContentType"] == "application/pdf"

    def test_openlineage_facets_on_start_name_the_translated_paths(self):
        operator = make_operator(
            filename=self.testfile1, dest_key=self.dest_key, dest_bucket=self.dest_bucket
        )

        lineage = operator.get_openlineage_facets_on_start()

        assert [(d.namespace, d.name) for d in lineage.inputs] == [("file", self.testfile1)]
        assert [(d.namespace, d.name) for d in lineage.outputs] == [("s3://dummy", self.dest_key)]
