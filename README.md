# JA4 Fingerprint Classification Pipeline

Automated JA4 TLS fingerprint analysis system that identifies normal vs. malicious client traffic using AWS WAF logs and LLM-powered classification.

## What It Does

This pipeline runs hourly to:
1. Query AWS WAF logs (via Athena) for JA4 TLS fingerprint statistics
2. Store fingerprint data in DynamoDB with historical tracking
3. Classify each fingerprint as `normal`, `malicious`, or `unknown` using hard rules + LLM
4. Generate a bot behavior report and save it to S3

## Architecture

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  WAF Logs   │────▶│   Athena    │────▶│  DynamoDB   │────▶│   Bedrock   │
│  (S3)       │     │  (Query)    │     │  (Store)    │     │  (Classify) │
└─────────────┘     └─────────────┘     └─────────────┘     └─────────────┘
                                                                     │
                                                                     ▼
                                                              ┌─────────────┐
                                                              │  S3 Report  │
                                                              └─────────────┘
```

**Flow:**
```
main.py
  ├── Phase 1: query_waf_logs.py → Athena SQL on WAF log table
  ├── Phase 2: fingerprint_store.py → Upsert to DynamoDB (ratio_history, hits, freq)
  ├── Phase 3: LLM classification (hard rules first, then Bedrock Converse API)
  └── Phase 4: report_generator.py → Markdown report to S3
```

## Prerequisites

- **AWS Account** with the following services configured:
  - WAF logging enabled (logs delivered to S3)
  - Athena (to query WAF logs)
  - DynamoDB (fingerprint data store)
  - S3 (report storage + Athena query results)
  - Bedrock (Claude model access for classification)
- **Python 3.11+**
- **AWS credentials** configured (via environment, profile, or IAM role)

## Setup

### 1. Create WAF Log Table in Athena

Run this DDL in your Athena console (replace placeholder values):

```sql
CREATE EXTERNAL TABLE waf_logs(
  `timestamp` bigint,
  `formatversion` int,
  `webaclid` string,
  `terminatingruleid` string,
  `terminatingruletype` string,
  `action` string,
  `httpsourcename` string,
  `httpsourceid` string,
  `httprequest` struct<clientip:string,country:string,headers:array<struct<name:string,value:string>>,uri:string,args:string,httpversion:string,httpmethod:string,requestid:string,fragment:string,scheme:string,host:string>,
  `ja3fingerprint` string,
  `ja4fingerprint` string,
  `requestbodysize` int)
PARTITIONED BY (`log_time` string)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
STORED AS INPUTFORMAT 'org.apache.hadoop.mapred.TextInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://YOUR-WAF-LOG-BUCKET/AWSLogs/ACCOUNT_ID/WAFLogs/cloudfront/WEBACL_NAME/'
TBLPROPERTIES (
  'projection.enabled'='true',
  'projection.log_time.format'='yyyy/MM/dd/HH/mm',
  'projection.log_time.interval'='5',
  'projection.log_time.interval.unit'='minutes',
  'projection.log_time.range'='2025/01/01/00/00,NOW',
  'projection.log_time.type'='date',
  'storage.location.template'='s3://YOUR-WAF-LOG-BUCKET/AWSLogs/ACCOUNT_ID/WAFLogs/cloudfront/WEBACL_NAME/${log_time}')
```

### 2. Create DynamoDB Table

```bash
aws dynamodb create-table \
  --table-name fingerprint-repo \
  --attribute-definitions \
    AttributeName=JA4,AttributeType=S \
    AttributeName=firstSeen,AttributeType=S \
  --key-schema \
    AttributeName=JA4,KeyType=HASH \
    AttributeName=firstSeen,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST
```

### 3. Configure Environment

```bash
cp .env.example .env
# Edit .env with your actual values
```

### 4. Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Analyze a specific hour
python main.py --date 20250615 --hour 14

# Default: analyze 2 hours ago (UTC)
python main.py
```

## Configuration

All configuration is via environment variables (see `.env.example`):

| Variable | Description | Default |
|----------|-------------|---------|
| `AWS_REGION` | AWS region for Athena | `us-east-1` |
| `ATHENA_DATABASE` | Athena database name | `default` |
| `ATHENA_TABLE` | WAF log table name | `waf_logs` |
| `ATHENA_WORKGROUP` | Athena workgroup | `primary` |
| `ATHENA_OUTPUT_LOCATION` | S3 path for Athena results | — |
| `FINGERPRINT_TABLE` | DynamoDB table name | `fingerprint-repo` |
| `REPORT_BUCKET` | S3 bucket for reports | — |
| `BEDROCK_MODEL_ID` | Bedrock model ID | `us.anthropic.claude-sonnet-4-20250514` |
| `BEDROCK_REGION` | Region for Bedrock API | `us-east-1` |
| `SILENT_PERIOD_HOURS` | Hours before LLM classification starts | `24` |
| `TOP_N_JA4` | Top N fingerprints to analyze per run | `20` |

## How It Works

### Classification Logic

1. **Hard Rules** (applied first, no LLM needed):
   - First appearance + >15% of total requests → `malicious`

2. **Silent Period**:
   - Fingerprints seen for less than `SILENT_PERIOD_HOURS` are data-collected only (no classification)

3. **LLM Classification** (via Bedrock Claude):
   - Analyzes JA4 TLS parameters (protocol, version, cipher count, ALPN)
   - Considers ratio_history trends (stable vs. spike)
   - Checks historical classification consistency

### DynamoDB Schema

| Field | Type | Description |
|-------|------|-------------|
| `JA4` | String (PK) | JA4 fingerprint |
| `firstSeen` | String (SK) | ISO 8601 timestamp |
| `lastSeen` | String | Last observation time |
| `hits` | Number | Cumulative hit count |
| `freq` | Number | Number of collection cycles |
| `ratio_history` | List | Last 48 hourly traffic ratios |
| `ratio_180d` | Number | Lifetime traffic ratio |
| `classification` | String | normal / malicious / unknown / pending |
| `feature_summary` | String | LLM reasoning text |
| `cls_history_48h` | List | Last 48 classification results |
| `cls_summary` | Map | Lifetime classification counts |

## Running Tests

```bash
source .venv/bin/activate
python -m pytest tests/ -v
```

## Cloud Deployment (EventBridge + Lambda + AgentCore)

For automated hourly execution in AWS:

### Architecture

```
EventBridge (rate: 1 hour)
    → Lambda (compute date/hour, invoke agent)
        → Bedrock AgentCore Runtime (runs main.py container)
            → Athena (query WAF logs)
            → DynamoDB (store fingerprints)
            → Bedrock Claude (classify)
            → S3 (save reports)
```

### Prerequisites

- Terraform >= 1.5
- AWS CLI configured
- Bedrock AgentCore agent created and deployed

### Deploy Infrastructure

```bash
cd infra/
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your values

terraform init
terraform plan
terraform apply
```

### Resources Created

| Resource | Purpose |
|----------|---------|
| DynamoDB Table | Fingerprint data store |
| S3 Bucket (reports) | Bot behavior reports |
| S3 Bucket (athena-results) | Athena query output |
| Athena Workgroup | Query execution |
| Lambda Function | EventBridge → AgentCore trigger |
| EventBridge Rule | Hourly schedule |
| IAM Roles | Lambda + AgentCore permissions |

### Deploy AgentCore Agent

After `terraform apply`, use the `agentcore_role_arn` output to create your Bedrock AgentCore agent:

1. Package the application: `docker build -t fingerprint-collector .`
2. Push to ECR
3. Create AgentCore agent with the container image and IAM role
4. Update `terraform.tfvars` with the `agent_alias_arn`
5. Run `terraform apply` again to connect Lambda to the agent

## License

MIT
