"""RDS database instances and subnet groups. Passwords are not part of what the API returns, and are never asked for."""

from __future__ import annotations

from typing import Any

from .core import Scan, tag_dict


def scan_databases(scan: Scan) -> None:
    for db in scan.pages("rds", "DescribeDBInstances", "DBInstances") or []:
        ident = db["DBInstanceIdentifier"]
        endpoint = db.get("Endpoint") or {}
        values: dict[str, Any] = {
            "id": ident, "identifier": ident, "arn": db.get("DBInstanceArn"), "engine": db.get("Engine"),
            "engine_version": db.get("EngineVersion"), "instance_class": db.get("DBInstanceClass"),
            "allocated_storage": db.get("AllocatedStorage"), "storage_type": db.get("StorageType"), "multi_az": bool(db.get("MultiAZ")),
            "backup_retention_period": db.get("BackupRetentionPeriod"), "backup_window": db.get("PreferredBackupWindow"),
            "port": endpoint.get("Port") or db.get("DbInstancePort"), "username": db.get("MasterUsername"), "db_name": db.get("DBName"),
            "publicly_accessible": bool(db.get("PubliclyAccessible")),
            "vpc_security_group_ids": [g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups") or []],
            "iam_database_authentication_enabled": bool(db.get("IAMDatabaseAuthenticationEnabled")),
            "performance_insights_enabled": bool(db.get("PerformanceInsightsEnabled")),
            "monitoring_interval": db.get("MonitoringInterval") or 0,
            "replicate_source_db": db.get("ReadReplicaSourceDBInstanceIdentifier") or "",
            "db_subnet_group_name": (db.get("DBSubnetGroup") or {}).get("DBSubnetGroupName"), "tags": tag_dict(db.get("TagList")),
        }
        groups = db.get("DBParameterGroups") or []
        if groups:
            values["parameter_group_name"] = groups[0].get("DBParameterGroupName")
        scan.new("aws_db_instance", ident, values)
    for group in scan.pages("rds", "DescribeDBSubnetGroups", "DBSubnetGroups") or []:
        scan.new("aws_db_subnet_group", group["DBSubnetGroupName"], {
            "id": group["DBSubnetGroupName"], "name": group["DBSubnetGroupName"], "vpc_id": group.get("VpcId"),
            "subnet_ids": [s["SubnetIdentifier"] for s in group.get("Subnets") or []]})
