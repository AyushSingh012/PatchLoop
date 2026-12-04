# Fixture image: the locked runtime packages on Python/Alpine. FAKE_TOKEN stands in for a
# secret build arg; the RUN step prints it on purpose so tests can check VulnPilot's
# build log never contains it.
FROM python:3.12-alpine
ARG FAKE_TOKEN
RUN test -n "$FAKE_TOKEN" && echo "build arg seen: $FAKE_TOKEN"
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.11.6 \
 && uv export --frozen --no-dev --no-emit-project -o /tmp/req.txt \
 && pip install --no-cache-dir --root-user-action=ignore -r /tmp/req.txt
