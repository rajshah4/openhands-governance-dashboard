FROM node:22-alpine AS web-builder
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DASHBOARD_HOST=0.0.0.0 \
    DASHBOARD_PORT=12000
WORKDIR /app
RUN addgroup --system dashboard && adduser --system --ingroup dashboard dashboard
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py fetch_data.py analyze_events.py ./
COPY dashboard_pack ./dashboard_pack
COPY static ./static
COPY --from=web-builder /build/web/dist ./web/dist
USER dashboard
EXPOSE 12000
CMD ["gunicorn", "--bind", "0.0.0.0:12000", "--workers", "2", "--threads", "4", "--access-logfile", "-", "app:app"]
