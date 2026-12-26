# SentinelX — AWS Deployment Guide

## Architecture on AWS
- **Amazon ECR / Docker Hub:** stores `sentinelx-api` and `sentinelx-dashboard` images.
- **Amazon EC2 (`t3.medium`, Ubuntu 24.04) or ECS Fargate:** runs FastAPI, Streamlit, and Kafka.
- **Amazon RDS for PostgreSQL 17:** managed database replacing local PostgreSQL (`DATABASE_URL`).
- **Amazon OpenSearch Service (optional):** long-term log analytics (`--profile full`).

## Deploy on EC2 with Docker Compose
1. Launch Ubuntu 24.04 EC2 (`t3.medium`). Allow port `22` (your IP) and `8501` (Streamlit).
2. Install Docker:
   ```bash
   sudo apt update && sudo apt install -y docker.io docker-compose-v2 git
   sudo usermod -aG docker ubuntu
   ```
3. Clone your repo, add `.env`, and start:
   ```bash
   git clone https://github.com/<your-username>/SentinelX.git
   cd SentinelX
   docker compose up -d --build
   ```

## Optional: Amazon ECR Push
Add these GitHub Actions secrets to also push images to ECR:
`AWS_ECR_REGISTRY`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`.