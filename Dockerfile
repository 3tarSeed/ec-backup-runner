FROM postgres:17-bookworm@sha256:c7a16500f728a9c09731e772f228ee7a29615585e8019772f05b620522f62d03
RUN apt-get update && apt-get install -y --no-install-recommends python3 age rclone ca-certificates && rm -rf /var/lib/apt/lists/*
ADD https://supabase-downloads.s3-ap-southeast-1.amazonaws.com/prod/ssl/prod-ca-2021.crt /usr/local/share/ca-certificates/supabase-prod-ca-2021.crt
RUN chmod 644 /usr/local/share/ca-certificates/supabase-prod-ca-2021.crt && openssl verify -CAfile /usr/local/share/ca-certificates/supabase-prod-ca-2021.crt /usr/local/share/ca-certificates/supabase-prod-ca-2021.crt && update-ca-certificates
RUN rclone copyto --metadata --metadata-set content-type=text/plain --help >/dev/null
COPY *.py /opt/ec-backup/
WORKDIR /opt/ec-backup
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT []
CMD ["python3", "backup.py", "--help"]
