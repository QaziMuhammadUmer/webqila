# AWS EC2 Frontend Deployment Guide (Amazon Linux 2023)

## Target Node Role
- **Cloud / Instance:** AWS EC2 (Amazon Linux 2023, `t3.small` / 2 GB RAM, 16 GB gp3 EBS)
- **Web Server:** Nginx (static SPA serving + security headers)
- **Responsibilities:** Serves the compiled React + Vite + TypeScript `dist/` bundle **only**.
- **Strict Separation:** Do **not** install Python, FastAPI, scanner workers, Redis, or MySQL on this AWS node. All API traffic goes over HTTPS to the OCI Compute backend.

## 1. Security Group Rules
| Direction | Protocol | Port | Source | Purpose |
|---|---|---|---|---|
| Inbound | TCP | 80 | `0.0.0.0/0` | HTTP -> HTTPS redirect |
| Inbound | TCP | 443 | `0.0.0.0/0` | Public HTTPS web app |
| Inbound | TCP | 22 | Admin IP `/32` only | SSH administration |
| Outbound | TCP | 443 | OCI API Endpoint / `0.0.0.0/0` | Package updates |

## 2. Build Static Bundle Locally or in CI
```bash
# Set the public OCI API base URL at build time (no secrets in VITE_* vars)
export VITE_WEBQILA_API_BASE_URL="https://api.webqila.example.com/api/v1"
npm ci
npm run build
```

## 3. Install & Configure Nginx on Amazon Linux 2023
```bash
sudo dnf update -y
sudo dnf install -y nginx certbot python3-certbot-nginx
sudo mkdir -p /var/www/webqila
sudo rsync -avz --delete dist/ /var/www/webqila/
sudo chown -R nginx:nginx /var/www/webqila
sudo chmod -R 755 /var/www/webqila

# Copy Nginx config
sudo cp deployment/aws-frontend/nginx.conf /etc/nginx/conf.d/webqila.conf
# Replace api.webqila.example.com and app.webqila.example.com with your real domains
sudo nginx -t
sudo systemctl enable --now nginx
```

## 4. Enable TLS (Let's Encrypt)
```bash
sudo certbot --nginx -d app.webqila.example.com
sudo systemctl reload nginx
```

## 5. CORS & Security Checklist
- Ensure `WEBQILA_CORS_ORIGINS` on the OCI backend includes **only** `https://app.webqila.example.com`.
- Keep `VITE_*` variables strictly public (API base URL only). Never embed DB passwords, JWT secrets, or API keys in the frontend build.
- Confirm Nginx `Content-Security-Policy` `connect-src` matches your exact OCI HTTPS API origin.
- Direct browser navigation to `/admin` must work via the Nginx `try_files $uri $uri/ /index.html;` SPA fallback.

## 6. Post-Deploy Smoke Check
```bash
curl -I https://app.webqila.example.com
curl -I https://app.webqila.example.com/admin
curl -sS https://api.webqila.example.com/api/v1/health
```

## 7. Rollback
Keep the previous release in `/var/www/webqila.prev` before syncing:
```bash
sudo rm -rf /var/www/webqila.prev && sudo cp -a /var/www/webqila /var/www/webqila.prev
# To roll back:
sudo mv /var/www/webqila /var/www/webqila.bad && sudo mv /var/www/webqila.prev /var/www/webqila
sudo systemctl reload nginx
```
