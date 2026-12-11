# The attack lab's tool image (labs/attack/README.md). Built by
# labs/attack/setup on the lab while its temporary route to the internet is
# open; after that the lab has none. Everything the tools need at run time is
# baked in here: the tools themselves, nuclei's templates and the payload
# lists, all pinned, so the lab runs fully offline.
#
# Every source is pinned except the Alpine packages: Go tools by release
# version and sha256, the Python packages by version and sha256
# (requirements.txt), the Python and Perl tools by the exact commit the data
# manifest records (training/data/manifest.yaml, attack-lab and
# attack-lab-test), the templates and payload lists by commit. The build verifies each checkout against its pin, so a
# moved tag cannot change what is installed. amd64 only (the lab is a Hetzner
# x86 server).
FROM docker.io/library/python:3.12-alpine3.21@sha256:d4f9227f21409479c7fe92288f2e40b1a56ae591c8ad3b5446dfeaef90f67857

SHELL ["/bin/sh", "-euc"]

# Alpine packages come from its signed repository, unpinned. coreutils for
# GNU timeout, which kills the tool's whole process group (BusyBox's kills
# only its direct child).
COPY requirements.txt /tmp/requirements.txt
RUN apk add --no-cache git perl perl-net-ssleay curl unzip ca-certificates coreutils \
    && python3 -m pip install --no-cache-dir --break-system-packages \
        --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

# --- Go tools: release binaries pinned by sha256 (amd64). -------------------
# Archives are unpacked into a scratch directory and the binary is found by
# name, so the archive's internal layout does not matter.
RUN cd /tmp && mkdir x \
    && curl -fsSL -o nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip \
    && echo "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6  nuclei.zip" | sha256sum -c - \
    && unzip -q nuclei.zip nuclei -d /usr/local/bin && chmod 755 /usr/local/bin/nuclei \
    && curl -fsSL -o ffuf.tgz https://github.com/ffuf/ffuf/releases/download/v2.3.0/ffuf_2.3.0_linux_amd64.tar.gz \
    && echo "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb  ffuf.tgz" | sha256sum -c - \
    && tar -xzf ffuf.tgz -C x && install -m 755 "$(find x -type f -name ffuf | head -n 1)" /usr/local/bin/ffuf \
    && curl -fsSL -o dalfox.tgz https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-linux-x86_64-musl.tar.gz \
    && echo "26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4  dalfox.tgz" | sha256sum -c - \
    && tar -xzf dalfox.tgz -C x && install -m 755 "$(find x -type f -name dalfox | head -n 1)" /usr/local/bin/dalfox \
    && rm -rf /tmp/x /tmp/*.zip /tmp/*.tgz \
    && ffuf -V >/dev/null

# --- Python and Perl tools, pinned to the manifest's commits. ---------------
# clone_at URL DIR COMMIT: clone, check out the commit, verify, drop .git.
RUN set -eu; mkdir -p /opt/tools; clone_at() { \
        n=0; until git clone --quiet "$1" "$2"; do \
            n=$((n + 1)); [ "$n" -lt 4 ] || exit 1; rm -rf "$2"; sleep $((n * 10)); \
        done; \
        git -C "$2" checkout --quiet "$3"; \
        got="$(git -C "$2" rev-parse HEAD)"; \
        [ "$got" = "$3" ] || { echo "$2: got $got, want $3" >&2; exit 1; }; \
        rm -rf "$2/.git"; \
    }; \
    clone_at https://github.com/sqlmapproject/sqlmap /opt/tools/sqlmap ea8c6bdb63a3b2da1584f328836eb0d28116f7c4; \
    clone_at https://github.com/commixproject/commix /opt/tools/commix 06beb622db6f9b8ffe4e51f7dea4414303c750ce; \
    clone_at https://github.com/r0oth3x49/ghauri /opt/tools/ghauri 18e367781caca5f9783a242f34aa90164edc902a; \
    clone_at https://github.com/s0md3v/XSStrike /opt/tools/xsstrike 65dd68ae9051ce7cecf3be23fbda6e329d8580af; \
    clone_at https://github.com/sullo/nikto /opt/tools/nikto 150cb9ef535eda24964253728374beddeed42607

RUN ln -s /opt/tools/sqlmap/sqlmap.py /usr/local/bin/sqlmap \
    && ln -s /opt/tools/commix/commix.py /usr/local/bin/commix \
    && ln -s /opt/tools/ghauri/ghauri.py /usr/local/bin/ghauri \
    && ln -s /opt/tools/xsstrike/xsstrike.py /usr/local/bin/xsstrike \
    && printf '#!/bin/sh\nexec perl /opt/tools/nikto/program/nikto.pl "$@"\n' >/usr/local/bin/nikto \
    && chmod 755 /usr/local/bin/nikto \
    && sed -i 's/^#*FAILURES=.*/FAILURES=500/' /opt/tools/nikto/program/nikto.conf.default

# --- nuclei templates (offline), pinned. ------------------------------------
RUN git clone --quiet --branch v10.5.3 --depth 1 \
        https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
    && got="$(git -C /opt/nuclei-templates rev-parse HEAD)" \
    && [ "$got" = "06e2a782a9a17331248f1d5b970e155b825213df" ] || { echo "nuclei-templates: $got" >&2; exit 1; } \
    && rm -rf /opt/nuclei-templates/.git

# --- payload lists (offline), pinned; only the directories the driver uses.
RUN set -eu; \
    git clone --quiet --filter=blob:none --no-checkout https://github.com/swisskyrepo/PayloadsAllTheThings /opt/payloads/patt; \
    git -C /opt/payloads/patt sparse-checkout init --no-cone; \
    git -C /opt/payloads/patt sparse-checkout set '/*/Intruder/*' '/*/Intruders/*'; \
    git -C /opt/payloads/patt checkout --quiet 08ea40e77db3f42ef8f20c65196f3936a19b6c86; \
    [ "$(git -C /opt/payloads/patt rev-parse HEAD)" = 08ea40e77db3f42ef8f20c65196f3936a19b6c86 ]; \
    git clone --quiet --filter=blob:none --no-checkout https://github.com/fuzzdb-project/fuzzdb /opt/payloads/fuzzdb; \
    git -C /opt/payloads/fuzzdb sparse-checkout init --no-cone; \
    git -C /opt/payloads/fuzzdb sparse-checkout set '/attack/'; \
    git -C /opt/payloads/fuzzdb checkout --quiet 5656ab25dc6bb43bae32236fab775658a90d7380; \
    [ "$(git -C /opt/payloads/fuzzdb rev-parse HEAD)" = 5656ab25dc6bb43bae32236fab775658a90d7380 ]; \
    rm -rf /opt/payloads/patt/.git /opt/payloads/fuzzdb/.git

# The driver mounts itself read-only and runs the runs; no tool runs on its
# own. nuclei reads only the vendored templates, never the internet.
ENV NUCLEI_TEMPLATES=/opt/nuclei-templates
# commix and sqlmap write their session files next to themselves or in $HOME.
RUN addgroup -S lab && adduser -S -G lab lab && chown -R lab:lab /opt/tools
USER lab
WORKDIR /work
ENTRYPOINT ["/bin/sh"]
