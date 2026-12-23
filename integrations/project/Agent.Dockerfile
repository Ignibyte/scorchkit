FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gnupg python3 \
 && install -m 0755 -d /etc/apt/keyrings \
 && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
 && chmod a+r /etc/apt/keyrings/docker.asc \
 && echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list \
 && apt-get update && apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://omp.sh/install | sh -s -- --binary --ref v19.8.4
ENV PATH="/root/.local/bin:${PATH}"
RUN printf '#!/bin/sh\nprintf %%s "$BLACKFROST_API_KEY"\n' > /usr/local/bin/bf-key && chmod 0755 /usr/local/bin/bf-key
RUN mkdir -p /root/.omp/agent /etc/scorchkit /work
COPY agent/models.yml /root/.omp/agent/models.yml
COPY agent/config.yml /root/.omp/agent/config.yml
COPY agent/operator.md /etc/scorchkit/operator.md
COPY agent/red-approve.yml /etc/scorchkit/red-approve.yml
COPY agent/confine.py /etc/scorchkit/confine.py
COPY agent/red-confine-hook.ts /etc/scorchkit/red-confine-hook.ts
COPY agent/engage /usr/local/bin/engage
RUN chmod 0755 /usr/local/bin/engage
WORKDIR /work
