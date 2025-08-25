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
      cidrBlock: '10.205.0.0/16',          // 65,536 total IPs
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

    // --- INBOUND ACL RULES ---
    // Add inbound rules - HTTPS and database access only
    
    // Rule 100: Allow HTTPS traffic from within VPC
    new ec2.CfnNetworkAclEntry(this, 'AllowHttpsInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 100,
      protocol: 6, // TCP
      portRange: { from: 443, to: 443 },
      cidrBlock: '10.205.0.0/16',
      ruleAction: 'allow'
    });

    // putting all database just so we have it for other projects 
    // Rule 110: Allow MySQL/Aurora (3306)
    new ec2.CfnNetworkAclEntry(this, 'AllowMySQLInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 110,
      protocol: 6, // TCP
      portRange: { from: 3306, to: 3306 },
      cidrBlock: '10.205.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 120: Allow PostgreSQL (5432)
    new ec2.CfnNetworkAclEntry(this, 'AllowPostgreSQLInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 120,
      protocol: 6, // TCP
      portRange: { from: 5432, to: 5432 },
      cidrBlock: '10.205.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 130: Allow SQL Server (1433)
    new ec2.CfnNetworkAclEntry(this, 'AllowSQLServerInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 130,
      protocol: 6, // TCP
      portRange: { from: 1433, to: 1433 },
      cidrBlock: '10.205.0.0/16',
      ruleAction: 'allow'
    });

    // Rule 200: Allow ephemeral ports for return traffic (required for stateless ACLs)
    new ec2.CfnNetworkAclEntry(this, 'AllowEphemeralInbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 200,
      protocol: 6, // TCP
      portRange: { from: 32768, to: 65535 },//double check for security 
      cidrBlock: '0.0.0.0/0',
      ruleAction: 'allow'
    });

    // --- OUTBOUND ACL RULES ---
    // Rule 100: Allow all outbound traffic (can be restricted further if needed)
    new ec2.CfnNetworkAclEntry(this, 'AllowAllOutbound', {
      networkAclId: customNetworkAcl.ref,
      ruleNumber: 100,
      protocol: -1, // All protocols
      cidrBlock: '0.0.0.0/0',
      ruleAction: 'allow',
      egress: true
    });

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
    // 4) SUBNETS - Network Segmentation (2 Public + 2 Private)
    // =================================================================
    // Create 4 Subnets - Multi-AZ for high availability
    
    // --- PUBLIC SUBNETS (Internet accessible) ---
    const publicSubnet1 = new ec2.CfnSubnet(this, 'PublicSubnet1', {
      vpcId: vpc.ref,
      cidrBlock: '10.205.0.0/24',        // 256 IPs
      availabilityZone: 'us-east-1a',
      mapPublicIpOnLaunch: true,          // Auto-assign public IPs
      tags: [{ key: 'Name', value: 'PublicSubnet1' }]
    });

    const publicSubnet2 = new ec2.CfnSubnet(this, 'PublicSubnet2', {
      vpcId: vpc.ref,
      cidrBlock: '10.205.1.0/24',        // 256 IPs
      availabilityZone: 'us-east-1b',
      mapPublicIpOnLaunch: true,          // Auto-assign public IPs
      tags: [{ key: 'Name', value: 'PublicSubnet2' }]
    });

    // --- PRIVATE SUBNETS (No direct internet access) ---
    const privateSubnet1 = new ec2.CfnSubnet(this, 'PrivateSubnet1', {
      vpcId: vpc.ref,
      cidrBlock: '10.205.2.0/24',        // 256 IPs
      availabilityZone: 'us-east-1a',
      mapPublicIpOnLaunch: false,         // No public IPs
      tags: [{ key: 'Name', value: 'PrivateSubnet1' }]
    });

    const privateSubnet2 = new ec2.CfnSubnet(this, 'PrivateSubnet2', {
      vpcId: vpc.ref,
      cidrBlock: '10.205.3.0/24',        // 256 IPs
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
      groupDescription: 'Allow HTTPS from VPC to interface endpoints',
      securityGroupIngress: [{
        ipProtocol: 'tcp',
        fromPort: 443,
        toPort: 443,
        cidrIp: '10.205.0.0/16',
        description: 'Allow 443 from VPC'
      }],
      securityGroupEgress: [{
        ipProtocol: 'tcp',
        fromPort: 443,
        toPort: 443,
        cidrIp: '0.0.0.0/0',
        description: 'Allow 443 egress'
      }],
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
    // Security Group for the EC2 instance - Restricts traffic to/from instance
    const privateec2sg = new ec2.CfnSecurityGroup(this, 'Privateec2-ssm', {
      vpcId: vpc.ref,
      groupDescription: 'Allow HTTPS and database egress only.',
      // No inbound rules = No inbound access (except via SSM)
      securityGroupEgress: [
        {
          ipProtocol: 'tcp',
          fromPort: 443,
          toPort: 443,
          cidrIp: '10.205.0.0/16',
          description: 'Allow 443 to VPC'
        },
        {
          ipProtocol: 'udp',
          fromPort: 53,
          toPort: 53,
          cidrIp: '169.254.169.253/32',
          description: 'Allow UDP/53 to VPC resolver'
        },
        {
          ipProtocol: 'tcp',
          fromPort: 53,
          toPort: 53,
          cidrIp: '169.254.169.253/32',
          description: 'Allow TCP/53 to VPC resolver'
        },
        {
          ipProtocol: 'tcp',
          fromPort: 3306,
          toPort: 3306,
          cidrIp: '10.205.0.0/16',
          description: 'Allow MySQL/Aurora to VPC'
        },
        {
          ipProtocol: 'tcp',
          fromPort: 5432,
          toPort: 5432,
          cidrIp: '10.205.0.0/16',
          description: 'Allow PostgreSQL to VPC'
        },
        {
          ipProtocol: 'tcp',
          fromPort: 1433,
          toPort: 1433,
          cidrIp: '10.205.0.0/16',
          description: 'Allow SQL Server to VPC'
        }
      ],
      tags: [{ key: 'Name', value: 'Privateec2-ssm' }]
    });

    // =================================================================
    // 8) EC2 INSTANCE - The Actual Server
    // =================================================================
    // EC2 Instance deployed in private subnet with SSM access
    new ec2.CfnInstance(this, 'PrivateEc2', {
      imageId: ec2.MachineImage.latestAmazonLinux2023().getImage(this).imageId,
      instanceType: 't3.micro',                    // Free tier eligible
      subnetId: privateSubnet1.ref,                // Deploy in private subnet
      securityGroupIds: [privateec2sg.ref],        // Attach security group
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
    new ec2.CfnSubnetRouteTableAssociation(this, 'PublicSubnet1RouteAssociation', {
      subnetId: publicSubnet1.ref,
      routeTableId: customRouteTable.ref,
    });

    new ec2.CfnSubnetRouteTableAssociation(this, 'PublicSubnet2RouteAssociation', {
      subnetId: publicSubnet2.ref,
      routeTableId: customRouteTable.ref,
    });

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
