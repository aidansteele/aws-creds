#!/bin/bash
# Builds and deploys the IdP. Usage: ./deploy.sh DOMAIN HOSTED_ZONE_ID [stack-name]
# e.g. ./deploy.sh agent-creds.example.com Z0123456789ABC, for idp.agent-creds.example.com
# and issuer.agent-creds.example.com.
set -euo pipefail
export AWS_REGION=us-east-1 # Lambda Web Functions aren't in every Region; CloudFront lives here anyway
DOMAIN=${1:?usage: ./deploy.sh DOMAIN HOSTED_ZONE_ID [stack-name]}
ZONE=${2:?usage: ./deploy.sh DOMAIN HOSTED_ZONE_ID [stack-name]}
STACK=${3:-agent-creds}
BUCKET=$STACK-artifacts-$(aws sts get-caller-identity --query Account --output text)

# A versioned bucket for the function's code and for the CA bundle that
# CloudFront's mTLS trust store reads.
if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  aws s3api create-bucket --bucket "$BUCKET" >/dev/null
  aws s3api put-bucket-versioning --bucket "$BUCKET" --versioning-configuration Status=Enabled
  aws s3api put-bucket-policy --bucket "$BUCKET" --policy '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
    "Principal": {"Service": "lambda.amazonaws.com"}, "Action": ["s3:GetObject", "s3:GetObjectVersion"],
    "Resource": "arn:aws:s3:::'"$BUCKET"'/*"}]}'
fi

[ -f ca/ca.pem ] || go run ./admin init
mkdir -p build
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o build/idp ./idp
(cp idp/index.js build/ && cd build && rm -f idp.zip && zip -q idp.zip index.js idp)
put() { aws s3api put-object --bucket "$BUCKET" --key "$1" --body "$2" --query VersionId --output text; }

aws cloudformation deploy --stack-name "$STACK" --template-file template.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides Domain="$DOMAIN" HostedZoneId="$ZONE" ArtifactBucket="$BUCKET" \
  CodeVersion="$(put idp.zip build/idp.zip)" CaBundleVersion="$(put ca.pem ca/ca.pem)"
output() { aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }

# Turn on trusted identity propagation: copy our token's claims into every
# role session, where CloudTrail records them and IAM policies can test them.
aws iam update-open-id-connect-provider --open-id-connect-provider-arn "$(output OIDCProviderArn)" --context-provider '{
  "SubjectSourceKey": "sub",
  "SubjectTypeValue": "user",
  "KeyDefinitionList": [
    {"SourceKey": "agent"}, {"SourceKey": "agent_session"}, {"SourceKey": "agent_evidence"}, {"SourceKey": "device_serial"}
  ]}'

aws cloudformation describe-stacks --stack-name "$STACK" --query 'Stacks[0].Outputs' --output table
