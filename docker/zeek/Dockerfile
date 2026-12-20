# Zeek 9.0.0 (image chính thức, ghim digest) + gói zkg ja3 (Salesforce) và ja4 (FoxIO)
FROM zeek/zeek@sha256:70733f4e540ba1608e37e00c6a93d009f79734262c9ec2ba09d90aa9abc16de5
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends cmake make g++ libpcap-dev libssl-dev zlib1g-dev >/dev/null \
 && rm -rf /var/lib/apt/lists/*
RUN zkg autoconfig --force \
 && zkg install --force ja3 \
 && zkg install --force --skiptests zeek/foxio/ja4 \
 && zkg list installed > /zkg-installed.txt
WORKDIR /data
