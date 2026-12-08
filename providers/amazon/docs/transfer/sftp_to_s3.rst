 .. Licensed to the Apache Software Foundation (ASF) under one
    or more contributor license agreements.  See the NOTICE file
    distributed with this work for additional information
    regarding copyright ownership.  The ASF licenses this file
    to you under the Apache License, Version 2.0 (the
    "License"); you may not use this file except in compliance
    with the License.  You may obtain a copy of the License at

 ..   http://www.apache.org/licenses/LICENSE-2.0

 .. Unless required by applicable law or agreed to in writing,
    software distributed under the License is distributed on an
    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
    KIND, either express or implied.  See the License for the
    specific language governing permissions and limitations
    under the License.

=================
SFTP to Amazon S3
=================

Use the ``SFTPToS3Operator`` transfer to copy the data from a SFTP server to an Amazon Simple Storage Service (S3) file.


Prerequisite Tasks
------------------

.. include:: ../_partials/prerequisite_tasks.rst

Operators
---------

.. _howto/operator:SFTPToS3Operator:

SFTP to Amazon S3 transfer operator
===================================

This operator loads data from a SFTP server to an Amazon S3 file.

.. warning::

    ``SFTPToS3Operator`` is deprecated. Use the common.io
    :ref:`FileTransferOperator <howto/operator:FileTransferOperator>` instead, which the operator
    now runs for you when it can. It needs the sftp provider with its ``sshfs`` extra
    (``pip install 'apache-airflow-providers-sftp[sshfs]'``) and the amazon ``s3fs`` extra:

    .. code-block:: python

        from airflow.providers.common.io.operators.file_transfer import FileTransferOperator

        # One file
        FileTransferOperator(
            task_id="sftp_to_s3",
            src="sftp:///upload/report.csv",
            dst="s3://my-bucket/reports/report.csv",
            source_conn_id="ssh_default",
            dest_conn_id="aws_default",
            if_exists="overwrite",  # replace=True; "fail" is replace=False
        )

        # Every file of a directory whose name starts with "report_" (sftp_filenames="report_")
        FileTransferOperator(
            task_id="sftp_dir_to_s3",
            src="sftp:///upload/",
            dst="s3://my-bucket/reports/",
            match_glob="report_*",
            source_conn_id="ssh_default",
            dest_conn_id="aws_default",
            if_exists="fail",
        )

    ``sftp_remote_host`` becomes ``source_storage_options={"host": ...}``, ``encrypt`` and
    ``acl_policy`` become ``destination_storage_options={"ServerSideEncryption": "AES256",
    "ACL": ...}``, a list of ``sftp_filenames`` becomes ``match_names`` and ``gzip=True`` becomes
    ``compression="gzip"``. The file is always streamed, so ``use_temp_file`` has no equivalent. Until
    apache-airflow-providers-amazon 10.0.0, and with a deprecation warning, the operator keeps its
    previous transfer for what ``FileTransferOperator`` cannot do; see
    :ref:`howto/transfer:amazon:file-transfer-migration`.

To get more information about this operator visit:
:class:`~airflow.providers.amazon.aws.transfers.sftp_to_s3.SFTPToS3Operator`

Example usage:

.. exampleinclude:: /../../amazon/tests/system/amazon/aws/example_sftp_to_s3.py
    :language: python
    :dedent: 4
    :start-after: [START howto_transfer_sftp_to_s3]
    :end-before: [END howto_transfer_sftp_to_s3]

Reference
---------

* `AWS boto3 library documentation for Amazon S3 <https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/s3.html>`__
