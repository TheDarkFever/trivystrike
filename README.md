# Trivystrike

  Strike vulnerabilities across your AKS clusters using automated image discovery and multi-cluster scanning powered by Trivy.

# Overview
TrivyStrike is a Bash-based security automation tool designed to scan container images across multiple Azure Kubernetes Service (AKS) clusters using Trivy.

It enables security engineers, DevSecOps teams, and penetration testers to identify vulnerable workloads at scale by automatically discovering images from running Kubernetes pods and performing vulnerability analysis.

🔥 Key Features
 - 🔍 Multi-cluster scanning across Azure subscriptions
 - 📦 Automatic image discovery using kubectl
 - 🛡️ Vulnerability scanning powered by Trivy
 - 📄 Flexible output formats: JSON & CSV
 - 🔁 Retry logic for unstable or failed scans
 - 🔒 Execution locking to prevent concurrent runs
 - ⚡ Optimized performance with shared Trivy cache
 - 🧹 Automatic cleanup of temporary files and locks
   

🧰 Tech Stack
- Bash scripting
- Azure CLI
- kubectl
- Trivy
- jq

# Usage
 ```  chmod +x trivystrike.sh  ```
 
 ```  ./trivystrike.sh clusters.txt output.csv  ```


# Disclaimer

This project is not affiliated with Aqua Security or Trivy.
Use responsibly in environments where you have proper authorization.
