"""Optional read-only security posture check for one explicitly selected S3 bucket."""
import argparse,json,re,subprocess
from common import report

def aws(*args):
    return json.loads(subprocess.run(['aws',*args,'--output','json','--no-cli-pager'],check=True,capture_output=True,text=True,timeout=60).stdout)
def main():
    p=argparse.ArgumentParser();p.add_argument('--bucket',required=True);p.add_argument('--account',required=True);a=p.parse_args()
    if not re.fullmatch(r'[0-9]{12}',a.account) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',a.bucket):raise SystemExit('Specify your approved account and bucket name.')
    if aws('sts','get-caller-identity')['Account']!=a.account:raise SystemExit('Wrong AWS account; stop.')
    common=['--bucket',a.bucket,'--expected-bucket-owner',a.account]
    public=aws('s3api','get-public-access-block',*common)['PublicAccessBlockConfiguration']
    encrypt=aws('s3api','get-bucket-encryption',*common)['ServerSideEncryptionConfiguration']['Rules']
    version=aws('s3api','get-bucket-versioning',*common)
    checks={'public_access_block_all_enabled':all(public.get(k) is True for k in ['BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets']), 'encryption_configured':any(r.get('ApplyServerSideEncryptionByDefault',{}).get('SSEAlgorithm') in ['AES256','aws:kms','aws:kms:dsse'] for r in encrypt), 'versioning_enabled':version.get('Status')=='Enabled'}
    ok=all(checks.values());report('aws-posture',{'status':'pass' if ok else 'fail','scope':'read-only audit of one authorized S3 bucket; no cloud deployment or CloudTrail ingestion','checks':checks})
    if not ok:raise SystemExit(1)
if __name__=='__main__':main()
