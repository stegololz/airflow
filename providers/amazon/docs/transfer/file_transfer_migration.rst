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


.. _howto/transfer:amazon:file-transfer-migration:

======================================
Moving to FileTransferOperator (S3)
======================================

Under `AIP-132 <https://cwiki.apache.org/confluence/spaces/AIRFLOW/pages/467436039/AIP-132+One+transfer+operator+on+hook+contracts>`__
the file transfer operators below are deprecated wrappers over the common.io
:ref:`FileTransferOperator <howto/operator:FileTransferOperator>`. They keep their names, parameters,
templated fields and return value, map their arguments to ``FileTransferOperator`` when the task runs,
and emit a deprecation warning that spells out the new call. They are removed on the normal provider
deprecation schedule.

``FileTransferOperator`` needs a filesystem for both ends: the ``s3fs`` extra of this provider
(``pip install 'apache-airflow-providers-amazon[s3fs]'``) and, for SFTP, the ``sshfs`` extra of the
sftp provider (``pip install 'apache-airflow-providers-sftp[sshfs]'``).

LocalFilesystemToS3Operator
---------------------------

.. list-table::
   :header-rows: 1

   * - Argument
     - ``FileTransferOperator``
   * - ``filename``
     - ``src="file:///<absolute path>"``
   * - ``dest_bucket`` and ``dest_key`` (or an ``s3://`` URL in ``dest_key``)
     - ``dst="s3://<bucket>/<key>"``
   * - ``aws_conn_id``
     - ``dest_conn_id``
   * - ``replace``
     - ``if_exists="overwrite"`` (``True``) or ``"fail"`` (``False``)
   * - ``gzip=True``
     - ``compression="gzip"``
   * - ``encrypt=True``, ``acl_policy``, ``verify``
     - ``destination_storage_options={"ServerSideEncryption": "AES256", "ACL": ..., "verify": ...}``
   * - ``dest_s3_extra_args``
     - ``destination_storage_options={"s3_additional_kwargs": {...}}``. ``encrypt`` and ``acl_policy``
       still take precedence over ``ServerSideEncryption`` and ``ACL`` in it.

SFTPToS3Operator
----------------

.. list-table::
   :header-rows: 1

   * - Argument
     - ``FileTransferOperator``
   * - ``sftp_path`` (one file)
     - ``src="sftp:///<sftp_path>"``
   * - ``sftp_path`` with ``sftp_filenames``
     - ``src="sftp:///<sftp_path>/"`` (a directory, ending in ``/``)
   * - ``sftp_filenames="*"`` or ``"<prefix>"``
     - ``match_glob="*"`` or ``"<prefix>*"`` (top-level files only, as before)
   * - ``sftp_filenames=[...]``
     - ``match_names=[...]``
   * - ``s3_bucket`` and ``s3_key``
     - ``dst="s3://<bucket>/<key>"``, ending in ``/`` for several files
   * - ``sftp_conn_id``, ``aws_conn_id``
     - ``source_conn_id``, ``dest_conn_id``
   * - ``sftp_remote_host``
     - ``source_storage_options={"host": ...}``
   * - ``replace``
     - ``if_exists="overwrite"`` (``True``) or ``"fail"`` (``False``)
   * - ``gzip=True`` (with ``use_temp_file=True``, the default)
     - ``compression="gzip"``. The previous streaming upload (``use_temp_file=False``) did not compress.
   * - ``encrypt=True``, ``acl_policy``
     - ``destination_storage_options={"ServerSideEncryption": "AES256", "ACL": ...}``
   * - ``use_temp_file``
     - none: the file is always streamed, and never leaves a partial object

For several files the operator returns ``None`` and pushes no XCom, as before, while
``FileTransferOperator`` returns the list of copied keys.

Previous transfers kept until 10.0.0
------------------------------------

For the cases below ``FileTransferOperator`` has no equivalent yet. The operators run their previous
transfer (``S3Hook``, and ``SSHHook`` for SFTP) with an ``AirflowProviderDeprecationWarning`` that
names the argument. That code path is removed in apache-airflow-providers-amazon 10.0.0.

.. list-table::
   :header-rows: 1

   * - Operator
     - Case
     - Before 10.0.0
   * - both
     - The ``s3fs`` extra is not installed
     - Install it
   * - ``SFTPToS3Operator``
     - The ``sshfs`` extra of the sftp provider is not installed
     - Install it
   * - ``SFTPToS3Operator``
     - ``s3_filenames`` (renaming the files)
     - Copy with ``FileTransferOperator`` one task per file (for example
       ``FileTransferOperator.partial(...).expand_kwargs(...)``) with the new names in ``dst``
   * - ``SFTPToS3Operator``
     - ``fail_on_file_not_exist=False`` for one file or a list
     - Check for the file first (for example with ``SFTPSensor`` and ``soft_fail=True``)
   * - ``SFTPToS3Operator``
     - A relative ``sftp_path``
     - Use the absolute path
   * - ``SFTPToS3Operator``
     - Several files whose keys are ``s3_key`` followed by the file name without a ``/`` in between
     - End ``s3_key`` with ``/``, or copy one task per file
