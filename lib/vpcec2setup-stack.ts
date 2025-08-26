import * as ec2 from 'aws-cdk-lib/aws-ec2';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Stack, StackProps } from 'aws-cdk-lib';
import { Construct } from 'constructs';

export class NetworkStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    // =================================================================
    // 1) VPC CREATION - Main Network Foundation
    // =================================================================
    // Okay FULLL CONTROL STEP BYYYY STEPPP
    const vpc = new ec2.CfnVPC(this, 'CNG-Workload', {
      cidrBlock: '10.25.0.0/16',          // 65,536 total IPs
      enableDnsHostnames: true,             // Allow DNS hostnames
      enableDnsSupport: true,               // Enable DNS resolution
      instanceTenancy: 'default',           // Shared hardware
      tags: [{ key: 'Name', value: 'CNG-Workload' }]
    });

    // =================================================================
    // 2) NETWORK ACL - Subnet-Level Security (Stateless)
    // =================================================================
    // ACL Tarla Help - Custom Network ACL for enhanced security
    const customNetworkAcl = new ec2.CfnNetworkAcl(this, 'CustomNetworkAcl', {
      vpcId: vpc.ref,
      tags: [{ key: 'Name', value: 'CNG-Custom-NetworkAcl' }]
    });

    // --- INBOUND ACL RULES (Most Restrictive) ---
    // Rule 100: Allow SSM HTTPS traffic from VPC endpoints
    new ec2.CfnNetworkAclEntry(this, 'AllowSsmHttpsInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 100,
      protocol: 6, // TCP
      portRange: { from: 443, to: 443 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 110: Allow PostgreSQL traffic within VPC (for RDS)
    new ec2.CfnNetworkAclEntry(this, 'AllowPostgresInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 110,
      protocol: 6, // TCP
      portRange: { from: 5432, to: 5432 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 120: Allow ephemeral ports for return traffic (required for stateless ACLs)
    new ec2.CfnNetworkAclEntry(this, 'AllowEphemeralInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 120,
      protocol: 6, // TCP
      portRange: { from: 32768, to: 65535 }, // Linux ephemeral port range
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 130: Allow DNS responses (UDP 53)
    new ec2.CfnNetworkAclEntry(this, 'AllowDnsResponsesInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 130,
      protocol: 17, // UDP
      portRange: { from: 53, to: 53 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 900: Explicit DENY all other inbound traffic (security best practice)
    new ec2.CfnNetworkAclEntry(this, 'DenyAllOtherInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 900,
      protocol: -1, // All protocols
      cidrBlock: '0.0.0.0/0',
      ruleAction: 'deny'
    });

    // --- OUTBOUND ACL RULES (Principle of Least Privilege) ---
    // Rule 100: Allow HTTPS to AWS VPC endpoints only
    new ec2.CfnNetworkAclEntry(this, 'AllowHttpsToVpcEndpoints', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 100,
      protocol: 6, // TCP
      portRange: { from: 443, to: 443 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow',
      egress: true
    });

    // Rule 110: Allow PostgreSQL to RDS within VPC
    new ec2.CfnNetworkAclEntry(this, 'AllowPostgresOutbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 110,
      protocol: 6, // TCP
      portRange: { from: 5432, to: 5432 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow',
      egress: true
    });

    // Rule 120: Allow DNS queries (UDP 53)
    new ec2.CfnNetworkAclEntry(this, 'AllowDnsOutbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 120,
      protocol: 17, // UDP
      portRange: { from: 53, to: 53 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow',
      egress: true
    });

    // Rule 130: Allow ephemeral ports for outbound connections
    new ec2.CfnNetworkAclEntry(this, 'AllowEphemeralOutbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 130,
      protocol: 6, // TCP
      portRange: { from: 32768, to: 65535 },
      cidrBlock: '10.25.0.0/16',
      ruleAction: 'allow',
      egress: true
    });

    // Rule 900: Explicit DENY all other outbound traffic
    new ec2.CfnNetworkAclEntry(this, 'DenyAllOtherOutbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 900,
      protocol: -1, // All protocols
      cidrBlock: '0.0.0.0/0',
      ruleAction: 'deny',
      egress: true
    });

    //Check if explicit deny is created via CDK upon deployment.

    // =================================================================
    // 3) INTERNET GATEWAY - Public Internet Access
    // =================================================================
    // Internet Gateway for public internet connectivity
    const igw = new ec2.CfnInternetGateway(this, 'CNG-Workload-IGW', {
      tags: [{ key: 'Name', value: 'CNG-Workload-IGW' }]
    });

    // Attach Internet Gateway to VPC
    new ec2.CfnVPCGatewayAttachment(this, 'CNG-Workload-IGW-Attachment', {
      vpcId: vpc.ref,
      internetGatewayId: igw.ref
    });

    // =================================================================
    // 4) SUBNETS - Network Segmentation (2 Private)
    // =================================================================
    // Create 2 Subnets - Multi-AZ for high availability


    // --- PRIVATE SUBNETS (No direct internet access) ---
    const privateSubnet1 = new ec2.CfnSubnet(this, 'PrivateSubnet1', {
      vpcId: vpc.ref,
      cidrBlock: '10.25.0.0/24',        // 256 IPs
      availabilityZone: 'us-east-1a',
      mapPublicIpOnLaunch: false,         // No public IPs
      tags: [{ key: 'Name', value: 'PrivateSubnet1' }]
    });

    const privateSubnet2 = new ec2.CfnSubnet(this, 'PrivateSubnet2', {
      vpcId: vpc.ref,
      cidrBlock: '10.25.10.0/24',        // 256 IPs
      availabilityZone: 'us-east-1b',
      mapPublicIpOnLaunch: false,         // No public IPs
      tags: [{ key: 'Name', value: 'PrivateSubnet2' }]
    });


    // =================================================================
    // 5) VPC ENDPOINTS - Private AWS Service Access (SSM for EC2 Management)
    // =================================================================
    // Security Group for Interface Endpoints - Controls access to VPC endpoints
    const vpceSg = new ec2.CfnSecurityGroup(this, 'VpcEndpointSG', {
      vpcId: vpc.ref,
      groupDescription: 'Allow HTTPS from both private subnets to VPC endpoints',
      securityGroupIngress: [
        {
          ipProtocol: 'tcp',
          fromPort: 443,
          toPort: 443,
          cidrIp: '10.25.0.0/24', // PrivateSubnet1
          description: 'Allow 443 from PrivateSubnet1'
        },
        {
          ipProtocol: 'tcp',
          fromPort: 443,
          toPort: 443,
          cidrIp: '10.25.10.0/24', // PrivateSubnet2
          description: 'Allow 443 from PrivateSubnet2'
        }
      ],
      // Remove egress rules - use default allow all egress for VPC endpoints
      tags: [{ key: 'Name', value: 'VpcEndpointSG' }]
    });

    // VPC Endpoints required for Systems Manager (SSM) - Private AWS API access
    // SSM Core Service Endpoint
    new ec2.CfnVPCEndpoint(this, 'SsmEndpoint', {
      vpcId: vpc.ref,
      serviceName: `com.amazonaws.us-east-1.ssm`,
      subnetIds: [privateSubnet1.ref, privateSubnet2.ref],
      securityGroupIds: [vpceSg.ref],
      privateDnsEnabled: true,
      vpcEndpointType: 'Interface',
    });

    // SSM Messages Service Endpoint
    new ec2.CfnVPCEndpoint(this, 'SsmMessagesEndpoint', {
      vpcId: vpc.ref,
      serviceName: `com.amazonaws.us-east-1.ssmmessages`,
      subnetIds: [privateSubnet1.ref, privateSubnet2.ref],
      securityGroupIds: [vpceSg.ref],
      privateDnsEnabled: true,
      vpcEndpointType: 'Interface',
    });

    // EC2 Messages Service Endpoint
    new ec2.CfnVPCEndpoint(this, 'Ec2MessagesEndpoint', {
      vpcId: vpc.ref,
      serviceName: `com.amazonaws.us-east-1.ec2messages`,
      subnetIds: [privateSubnet1.ref, privateSubnet2.ref],
      securityGroupIds: [vpceSg.ref],
      privateDnsEnabled: true,
      vpcEndpointType: 'Interface',
    });

    // =================================================================
    // 6) IAM ROLES & POLICIES - EC2 Permissions
    // =================================================================
    // IAM Role for EC2 to use Systems Manager (SSM) - No SSH needed!
    const ec2Role = new iam.Role(this, 'Ec2SsmRole', {
      assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
      description: 'Role for EC2 instances to connect via SSM',
      managedPolicies: [
        iam.ManagedPolicy.fromAwsManagedPolicyName('AmazonSSMManagedInstanceCore'),
      ],
    });

    // Instance Profile to attach the role to EC2
    const ec2InstanceProfile = new iam.CfnInstanceProfile(this, 'EC2InstanceProfile', {
      roles: [ec2Role.roleName]
    });

    // =================================================================
    // 7) SECURITY GROUPS - Instance-Level Security (Stateful)
    // =================================================================
    // Security Group for EC2 SSM access - HTTPS egress only
    const ec2ssm = new ec2.CfnSecurityGroup(this, 'ec2-ssm', {
      vpcId: vpc.ref,
      groupDescription: 'EC2 SSM security group - HTTPS egress only',
      // NO inbound rules = Zero inbound access (SSM connects outbound)
      securityGroupEgress: [
        {
          ipProtocol: 'tcp',
          fromPort: 443,
          toPort: 443,
          cidrIp: '10.25.0.0/16', // Restricted to VPC CIDR only
          description: 'Allow HTTPS to VPC endpoints for SSM'
        },
        {
          ipProtocol: 'udp',
          fromPort: 53,
          toPort: 53,
          cidrIp: '10.25.0.0/16', // DNS queries within VPC only
          description: 'Allow DNS queries within VPC'
        }
      ],
      tags: [{ key: 'Name', value: 'ec2-ssm' }]
    });

    // Security Group for EC2 RDS access - PostgreSQL egress only
    const ec2rds = new ec2.CfnSecurityGroup(this, 'ec2-rds', {
      vpcId: vpc.ref,
      groupDescription: 'EC2 RDS security group - PostgreSQL egress only',
      // NO inbound rules = Zero inbound access
      securityGroupEgress: [
        {
          ipProtocol: 'tcp',
          fromPort: 5432,
          toPort: 5432,
          cidrIp: '10.25.0.0/16', // Restricted to VPC CIDR only
          description: 'Allow PostgreSQL to RDS within VPC'
        }
      ],
      tags: [{ key: 'Name', value: 'ec2-rds' }]
    });

    // Security Group for RDS Database (for future RDS instance)
    const rdsSg = new ec2.CfnSecurityGroup(this, 'rds-sg', {
      vpcId: vpc.ref,
      groupDescription: 'RDS PostgreSQL security group - EC2 access only',
      securityGroupIngress: [
        {
          ipProtocol: 'tcp',
          fromPort: 5432,
          toPort: 5432,
          sourceSecurityGroupId: ec2rds.ref, // Only from EC2-RDS security group
          description: 'Allow PostgreSQL from EC2 instances only'
        }
      ],
      // Default egress is sufficient for RDS
      tags: [{ key: 'Name', value: 'rds-sg' }]
    });

    // =================================================================
    // 8) EC2 INSTANCE - Backup RDS Access server
    // =================================================================
    // EC2 Instance deployed in private subnet with SSM access
    new ec2.CfnInstance(this, 'PrivateEc2', {
      imageId: ec2.MachineImage.latestAmazonLinux2023().getImage(this).imageId,
      instanceType: 't3.micro',                    // Free tier eligible
      subnetId: privateSubnet1.ref,                // Deploy in private subnet
      securityGroupIds: [ec2ssm.ref, ec2rds.ref], // Both separate security groups
      iamInstanceProfile: ec2InstanceProfile.ref,  // Attach IAM permissions
      tags: [{ key: 'Name', value: 'PrivateEc2' }]
    });


    // =================================================================
    // 9) ROUTING - Traffic Flow Control
    // =================================================================
    // SINGLE Custom Route Table for ALL Subnets (Full Control Approach)
    const customRouteTable = new ec2.CfnRouteTable(this, 'CNG-Workload-routetable', {
      vpcId: vpc.ref,
      tags: [{
        key: 'Name',
        value: 'CNG-Workload-routetable'
      }]
    });

    // Default route: Send all traffic (0.0.0.0/0) to Internet Gateway
    new ec2.CfnRoute(this, 'InternetGatewayRoute', {
      routeTableId: customRouteTable.ref,
      destinationCidrBlock: '0.0.0.0/0',
      gatewayId: igw.ref,
    });

    // Future: VPC Peering route (another time too tired)
    // new ec2.CfnRoute(this, 'VpcPeeringRoute', {
    //   routeTableId: customRouteTable.ref,
    //   destinationCidrBlock: '10.10.0.0/16',
    //   vpcPeeringConnectionId: 'pcx-06848d9e05ae5b26f',
    // });

    // =================================================================
    // 10) ASSOCIATIONS - Connect Components Together
    // =================================================================
    // --- ROUTE TABLE ASSOCIATIONS ---
    // Associate ALL subnets with the SINGLE custom route table

    new ec2.CfnSubnetRouteTableAssociation(this, 'PrivateSubnet1RouteAssociation', {
      subnetId: privateSubnet1.ref,
      routeTableId: customRouteTable.ref,
    });

    new ec2.CfnSubnetRouteTableAssociation(this, 'PrivateSubnet2RouteAssociation', {
      subnetId: privateSubnet2.ref,
      routeTableId: customRouteTable.ref,
    });

    // --- NETWORK ACL ASSOCIATIONS ---
    // Associate Network ACL with private subnets only (enhanced security)
    new ec2.CfnSubnetNetworkAclAssociation(this, 'PrivateSubnet1AclAssoc', {
      subnetId: privateSubnet1.ref,
      networkAclId: customNetworkAcl.ref
    });

    new ec2.CfnSubnetNetworkAclAssociation(this, 'PrivateSubnet2AclAssoc', {
      subnetId: privateSubnet2.ref,
      networkAclId: customNetworkAcl.ref
    });

    // =================================================================
    // 11) FUTURE ENHANCEMENTS - Commented Out for Later
    // =================================================================
    // VPC Peering Connection (twingate ??)
    // const peeringConnection = new ec2.CfnVPCPeeringConnection(this, 'VpcPeering', {
    //   vpcId: vpc.vpcId,
    //   peerVpcId: 'vpc-xxxxxxxxx', //  target VPC ID
    //   peerRegion: 'us-east-1',
    // });
    
    // // Add route to peering connection after it's created
    // new ec2.CfnRoute(this, 'VpcPeeringRoute', {
    //   routeTableId: customRouteTable.ref,
    //   destinationCidrBlock: '10.10.0.0/16',
    //   vpcPeeringConnectionId: peeringConnection.ref,
    // });
  }
}
