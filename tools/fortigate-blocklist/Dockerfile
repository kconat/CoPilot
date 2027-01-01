FROM python:3.13-alpine
RUN apk add --no-cache openssh-client-default && adduser -D -u 10001 blocklist && install -d -o blocklist /data
COPY blocklist.py /app/blocklist.py
USER blocklist
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/blocklist.py", "serve"]
