"""Other services that are in the account, listed by name only so the gap report can say what they are.

Nothing here is translated. Each entry is one list call; the details are not read.
"""

from __future__ import annotations

from typing import Any, Callable

from .core import Scan

# (service, operation, result key, terraform type, id and name from one item)
Item = dict[str, Any]
INVENTORY: list[tuple[str, str, str, str, Callable[[Item], dict[str, Any]]]] = [
    ("autoscaling", "DescribeAutoScalingGroups", "AutoScalingGroups", "aws_autoscaling_group",
     lambda i: {"id": i["AutoScalingGroupName"], "name": i["AutoScalingGroupName"], "min_size": i.get("MinSize"),
                "max_size": i.get("MaxSize"), "desired_capacity": i.get("DesiredCapacity")}),
    ("lambda", "ListFunctions", "Functions", "aws_lambda_function",
     lambda i: {"id": i["FunctionName"], "function_name": i["FunctionName"], "runtime": i.get("Runtime")}),
    ("sqs", "ListQueues", "QueueUrls", "aws_sqs_queue", lambda i: {"id": i, "name": str(i).rsplit("/", 1)[-1]}),
    ("sns", "ListTopics", "Topics", "aws_sns_topic",
     lambda i: {"id": i["TopicArn"], "arn": i["TopicArn"], "name": i["TopicArn"].rsplit(":", 1)[-1]}),
    ("dynamodb", "ListTables", "TableNames", "aws_dynamodb_table", lambda i: {"id": i, "name": i}),
    ("elasticache", "DescribeReplicationGroups", "ReplicationGroups", "aws_elasticache_replication_group",
     lambda i: {"id": i["ReplicationGroupId"], "replication_group_id": i["ReplicationGroupId"], "engine": i.get("Engine")}),
    ("efs", "DescribeFileSystems", "FileSystems", "aws_efs_file_system",
     lambda i: {"id": i["FileSystemId"], "creation_token": i.get("CreationToken")}),
    ("ecr", "DescribeRepositories", "repositories", "aws_ecr_repository",
     lambda i: {"id": i["repositoryName"], "name": i["repositoryName"]}),
]


def _label(item: Any, values: dict[str, Any]) -> str:
    return str(values.get("name") or values.get("function_name") or values.get("replication_group_id") or values["id"])


def scan_inventory(scan: Scan) -> None:
    for service, operation, key, rtype, shape in INVENTORY:
        for item in scan.pages(service, operation, key) or []:
            values = shape(item)
            scan.new(rtype, _label(item, values), values)
    # CloudFront is a global service whose list sits one level down
    for dist in scan.pages("cloudfront", "ListDistributions", "DistributionList.Items") or []:
        scan.new("aws_cloudfront_distribution", dist["Id"], {
            "id": dist["Id"], "domain_name": dist.get("DomainName"), "aliases": list((dist.get("Aliases") or {}).get("Items") or [])})
