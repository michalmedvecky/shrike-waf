# The attack lab's generated sink (app.py). Built by labs/attack/setup on the
# lab while its temporary route to the internet is open. Base pinned by
# digest. No dependencies beyond the Python standard library.
FROM docker.io/library/python:3.12-alpine3.21@sha256:d4f9227f21409479c7fe92288f2e40b1a56ae591c8ad3b5446dfeaef90f67857

RUN addgroup -S sink && adduser -S -G sink sink
COPY app.py /app/app.py
USER sink
ENV SINK_ADDR=0.0.0.0 SINK_PORT=8080
EXPOSE 8080
ENTRYPOINT ["python3", "/app/app.py"]
