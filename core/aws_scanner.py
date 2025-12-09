# core/aws_scanner.py
import boto3
import json
from botocore.exceptions import ClientError, NoCredentialsError, EndpointConnectionError
from models.finding import Finding, Severity

def scan_aws() -> list:
    findings = []

    try:
        # S3
        s3 = boto3.client('s3')
        buckets = s3.list_buckets().get('Buckets', [])
        for bucket in buckets:
            name = bucket['Name']
            try:
                pub_access = s3.get_public_access_block(Bucket=name)
                conf = pub_access['PublicAccessBlockConfiguration']
                blocked = all([
                    conf.get('BlockPublicAcls', True),
                    conf.get('IgnorePublicAcls', True),
                    conf.get('BlockPublicPolicy', True),
                    conf.get('RestrictPublicBuckets', True)
                ])
                if not blocked:
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title="Bucket S3 com acesso público permitido",
                        description="O bucket não bloqueia todas as formas de acesso público.",
                        affected_resource=f"S3/{name}",
                        recommendation="Ative todas as opções em 'Block Public Access'."
                    ))
            except ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchPublicAccessBlockConfiguration':
                    findings.append(Finding(
                        severity=Severity.CRITICAL,
                        title="Bucket S3 sem política de bloqueio público",
                        description="Nenhuma configuração de bloqueio de acesso público encontrada.",
                        affected_resource=f"S3/{name}",
                        recommendation="Configure 'Block Public Access' para este bucket."
                    ))
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                for grant in acl.get('Grants', []):
                    grantee = grant.get('Grantee', {})
                    uri = grantee.get('URI', '')
                    if uri in [
                        'http://acs.amazonaws.com/groups/global/AllUsers',
                        'http://acs.amazonaws.com/groups/global/AuthenticatedUsers'
                    ]:
                        findings.append(Finding(
                            severity=Severity.CRITICAL,
                            title="Bucket S3 com ACL pública",
                            description="O bucket permite leitura/escrita via ACL para todos os usuários.",
                            affected_resource=f"S3/{name}",
                            recommendation="Remova as permissões de 'AllUsers' da ACL do bucket."
                        ))
            except ClientError:
                pass

        # RDS
        rds = boto3.client('rds')
        instances = rds.describe_db_instances().get('DBInstances', [])
        for db in instances:
            if db.get('PubliclyAccessible'):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Instância RDS pública",
                    description=f"A instância RDS '{db['DBInstanceIdentifier']}' é acessível publicamente.",
                    affected_resource=f"RDS/{db['DBInstanceIdentifier']}",
                    recommendation="Defina 'PubliclyAccessible' como falso e use VPC."
                ))

        # Lambda
        lambda_client = boto3.client('lambda')
        functions = lambda_client.list_functions().get('Functions', [])
        for func in functions:
            try:
                policy = lambda_client.get_policy(FunctionName=func['FunctionName'])
                policy_doc = json.loads(policy['Policy'])
                if _has_wildcard_resource(policy_doc):
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        title="Função Lambda com política permissiva",
                        description=f"A função '{func['FunctionName']}' permite acesso a todos os recursos.",
                        affected_resource=f"Lambda/{func['FunctionName']}",
                        recommendation="Restrinja a política a recursos específicos."
                    ))
            except Exception:
                pass

        # Security Groups
        ec2 = boto3.client('ec2')
        sgs = ec2.describe_security_groups().get('SecurityGroups', [])
        for sg in sgs:
            for perm in sg.get('IpPermissions', []):
                for ip in perm.get('IpRanges', []):
                    if ip.get('CidrIp') == '0.0.0.0/0':
                        findings.append(Finding(
                            severity=Severity.HIGH,
                            title="Security Group com acesso aberto",
                            description=f"O Security Group '{sg['GroupName']}' permite tráfego de qualquer IP.",
                            affected_resource=f"EC2/SecurityGroup/{sg['GroupId']}",
                            recommendation="Restrinja IpRanges a redes específicas."
                        ))

        # IAM
        iam = boto3.client('iam')
        users = iam.list_users().get('Users', [])
        roles = iam.list_roles().get('Roles', [])
        entities = [(u['UserName'], 'User') for u in users] + [(r['RoleName'], 'Role') for r in roles]

        for name, entity_type in entities:
            try:
                if entity_type == 'User':
                    inline_policies = iam.list_user_policies(UserName=name)
                    policy_names = inline_policies.get('PolicyNames', [])
                    for pname in policy_names:
                        policy_doc = iam.get_user_policy(UserName=name, PolicyName=pname)
                        if _has_wildcard_resource(policy_doc['PolicyDocument']):
                            findings.append(Finding(
                                severity=Severity.HIGH,
                                title=f"{entity_type} com política inline permissiva",
                                description=f"A política inline '{pname}' permite acesso a todos os recursos.",
                                affected_resource=f"IAM/{entity_type}/{name}",
                                recommendation="Substitua Resource='*' por recursos específicos."
                            ))
                else:
                    inline_policies = iam.list_role_policies(RoleName=name)
                    policy_names = inline_policies.get('PolicyNames', [])
                    for pname in policy_names:
                        policy_doc = iam.get_role_policy(RoleName=name, PolicyName=pname)
                        if _has_wildcard_resource(policy_doc['PolicyDocument']):
                            findings.append(Finding(
                                severity=Severity.HIGH,
                                title=f"{entity_type} com política inline permissiva",
                                description=f"A política inline '{pname}' permite acesso a todos os recursos.",
                                affected_resource=f"IAM/{entity_type}/{name}",
                                recommendation="Substitua Resource='*' por recursos específicos."
                            ))
            except Exception:
                pass

    except (NoCredentialsError, EndpointConnectionError):
        findings.append(Finding(
            severity=Severity.LOW,
            title="Credenciais AWS não configuradas",
            description="Não foi possível autenticar na AWS.",
            affected_resource="AWS/Root",
            recommendation="Execute 'aws configure' ou defina AWS_ACCESS_KEY_ID e AWS_SECRET_ACCESS_KEY."
        ))
    except Exception as e:
        findings.append(Finding(
            severity=Severity.LOW,
            title="Falha ao escanear AWS",
            description=str(e),
            affected_resource="AWS/General",
            recommendation="Verifique permissões e conectividade."
        ))

    return findings

def _has_wildcard_resource(policy_doc):
    if isinstance(policy_doc, str):
        policy_doc = json.loads(policy_doc)
    
    for stmt in policy_doc.get('Statement', []):
        resource = stmt.get('Resource', [])
        if isinstance(resource, str):
            resource = [resource]
        if "*" in resource or any(r.endswith(":*") for r in resource):
            return True
    return False