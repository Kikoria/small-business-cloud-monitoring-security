FROM python@sha256:4c2cf9917bd1cbacc5e9b07320025bdb7cdf2df7b0ceaccb55e9dd7e30987419

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /workspace

COPY requirements.in /tmp/requirements.in

RUN python -m pip install --no-cache-dir -r /tmp/requirements.in
RUN python -m pip check

USER 65532:65532

ENTRYPOINT ["python3"]
