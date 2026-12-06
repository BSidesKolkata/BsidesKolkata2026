FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends yara python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /bench
COPY make_fixtures.py .
CMD ["python3", "make_fixtures.py"]
