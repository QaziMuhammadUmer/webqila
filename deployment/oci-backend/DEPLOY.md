# OCI Compute Backend & MySQL HeatWave Deployment Guide

## Target Nodes Role
1. **OCI Compute VM (Ampere A1 ARM64, 2 OCPU, 12 GB RAM)**
   - Runs **FastAPI** (`uvicorn`), the **WebQila** scanner package, and in-process background scan execution.
   - No Redis, Kafka, Kubernetes, or microservices required.
2. **OCI MySQL HeatWave (Managed DB System, MySQL 8.0.16+ / 8.4 compatible)**
   - Placed in a **private VCN subnet** with **no public IP**.
   - **Port `3306` is never exposed to the public internet.** Only the OCI Compute backend subnet security list may reach TCP `3306` over TLS (`ssl_ca`).

## 1. Network & VCN Security List
| Layer | Rule | Port | Source / Destination |
|---|---|---|---|
| Public Subnet / LB -> Compute | Allow Inbound | 443 | `0.0.0.0/0` (reverse proxy TLS) |
| Compute -> MySQL HeatWave (Private) | Allow Inbound | 3306 | Compute private subnet CIDR only |
| Public Internet -> MySQL HeatWave | **Deny** | 3306 | Never expose DB publicly |
| Admin -> Compute | Allow Inbound | 22 | Admin IP `/32` or OCI Bastion |

## 2. Database Bootstrap (OCI MySQL HeatWave)
Run from the OCI Compute VM inside the private VCN using the MySQL client with TLS enabled:
```bash
export DB_HOST="10.0.2.10"          # Private HeatWave endpoint
export DB_ADMIN="admin"             # HeatWave admin user
export DB_CA="/etc/webqila/oci-mysql-ca.pem"

mysql --ssl-mode=VERIFY_IDENTITY --ssl-ca="$DB_CA" -h "$DB_HOST" -u "$DB_ADMIN" -p \
  -e "CREATE DATABASE IF NOT EXISTS webqila CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"

# Apply 14-table schema, stored procedure, and baseline seed (in exact order)
mysql --ssl-mode=VERIFY_IDENTITY --ssl-ca="$DB_CA" -h "$DB_HOST" -u "$DB_ADMIN" -p webqila \
  < database/schema/001_webqila_mysql_heatwave.sql

mysql --ssl-mode=VERIFY_IDENTITY --ssl-ca="$DB_CA" -h "$DB_HOST" -u "$DB_ADMIN" -p webqila \
  < database/procedures/001_procedures.sql

mysql --ssl-mode=VERIFY_IDENTITY --ssl-ca="$DB_CA" -h "$DB_HOST" -u "$DB_ADMIN" -p webqila \
  < database/seed/001_seed_data.sql
```

Create a **least-privilege** application user (never run FastAPI as the HeatWave admin):
```sql
CREATE USER 'webqila_app'@'10.0.1.%' IDENTIFIED BY '<STRONG_RANDOM_PASSWORD>';
GRANT SELECT, INSERT, UPDATE, DELETE, EXECUTE ON webqila.* TO 'webqila_app'@'10.0.1.%';
FLUSH PRIVILEGES;
```

Or run Alembic migrations after configuring `/etc/webqila/webqila.env`:
```bash
cd /opt/webqila
source venv/bin/activate
set -a && source /etc/webqila/webqila.env && set +a
alembic -c backend/alembic.ini upgrade head
```

## 3. Compute VM Provisioning
```bash
sudo bash deployment/oci-backend/scripts/setup_env.sh
# Populate /etc/webqila/webqila.env with real production secrets
sudo chown root:webqila /etc/webqila/webqila.env
sudo chmod 640 /etc/webqila/webqila.env
```

Required production values:
- `WEBQILA_ENV=production`
- `WEBQILA_DATABASE_URL=mysql+pymysql://webqila_app:<PASSWORD>@10.0.2.10:3306/webqila?charset=utf8mb4`
- `WEBQILA_DB_SSL_CA=/etc/webqila/oci-mysql-ca.pem`
- `WEBQILA_JWT_SECRET_KEY=<>=32 random chars>`
- `WEBQILA_CORS_ORIGINS=https://app.webqila.example.com`
- `WEBQILA_ALLOW_PRIVATE_LAB_TARGETS=false`

## 4. Install & Start systemd Service
```bash
sudo cp deployment/oci-backend/systemd/webqila-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now webqila-api
sudo systemctl status webqila-api
```

## 5. Reverse Proxy & TLS
Configure Nginx in front of `127.0.0.1:8000` with Let's Encrypt TLS so clients connect only via `https://api.webqila.example.com`.

## 6. Verification & Backup
```bash
curl -sS https://api.webqila.example.com/api/v1/health
curl -sS https://api.webqila.example.com/api/v1/health/db
```
- Enable **OCI MySQL HeatWave Automatic Backups** (7–30 day retention) and test a point-in-time restore into a staging DB system before major schema migrations.
- Never commit `/etc/webqila/webqila.env` or TLS certificates to Git.
