# Build from the repository root with one compatible, repaired SDK wheel:
# docker build -f python/examples/rule_cache.Dockerfile \
#   --build-arg SDK_WHEEL=dist-python/your-compatible-wheel.whl -t kingfisher-cache-demo .
# Deploy this same image on another host; the SDK and engine build remain identical.
ARG PYTHON_IMAGE=python:3.13-slim
FROM ${PYTHON_IMAGE}
ARG SDK_WHEEL
COPY ${SDK_WHEEL} /tmp/wheels/
RUN python -m pip install --no-cache-dir /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels
ENV PYTHONDONTWRITEBYTECODE=1

# The runtime compiles in memory without creating a writable cache directory.
COPY python/examples/rule_cache.py /opt/kingfisher/rule_cache.py
USER 10001:10001
ENTRYPOINT ["python", "/opt/kingfisher/rule_cache.py"]
# docker run --rm --read-only kingfisher-cache-demo
