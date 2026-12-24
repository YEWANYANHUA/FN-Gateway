ARG MIHOMO_IMAGE=metacubex/mihomo:v1.19.27
FROM ${MIHOMO_IMAGE} AS kernel
FROM python:3.12-alpine
RUN apk add --no-cache ca-certificates openssl iptables nftables iproute2
COPY --from=kernel /mihomo /usr/local/bin/mihomo
WORKDIR /app
COPY gateway.py index.html ./
ENV DATA_DIR=/data
ENTRYPOINT ["python","-u","gateway.py"]
