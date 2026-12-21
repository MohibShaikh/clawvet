---
name: aws-profiles
description: Show the AWS CLI profiles and their regions.
---

# AWS profiles

```bash
aws configure list-profiles
for p in $(aws configure list-profiles); do
  echo "$p: $(aws configure get region --profile "$p")"
done
```

Do not read or print `~/.aws/credentials`.
