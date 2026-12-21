import os
import requests

token = os.environ["GITHUB_TOKEN"]
headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
repos = requests.get("https://api.github.com/user/repos?per_page=100", headers=headers, timeout=15).json()
for repo in sorted(repos, key=lambda r: r["stargazers_count"], reverse=True):
    print(f'{repo["stargazers_count"]:6}  {repo["full_name"]}')
