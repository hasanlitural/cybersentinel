FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
WORKDIR /app
COPY packaging/constraints-py312.txt /app/constraints.txt
RUN --mount=type=secret,id=ca_bundle \
    if [ -f /run/secrets/ca_bundle ]; then export PIP_CERT=/run/secrets/ca_bundle; fi; \
    python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: \
        -c constraints.txt pandas numpy scikit-learn python-dotenv jinja2 scipy python-dateutil \
    && python -m pip check \
    && install -d -o 10001 -g 10001 -m 0700 /reports

COPY --chmod=0444 cli.py LICENSE ./
COPY --chmod=0444 config/*.py config/
COPY --chmod=0444 core/*.py core/
COPY --chmod=0444 utils/*.py utils/
COPY --chmod=0444 data/rules/detection_rules.json data/rules/
RUN chmod 0555 config core utils data data/rules

USER 10001:10001
ENTRYPOINT ["python", "/app/cli.py"]
CMD ["--help"]
