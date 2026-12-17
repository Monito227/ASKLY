FROM python:3.12-slim
WORKDIR /app
COPY server.py ./server.py
COPY public ./public
ENV HOST=0.0.0.0 PORT=8000 ASKLY_DB=/app/askly.db
EXPOSE 8000
CMD ["python3", "server.py"]
