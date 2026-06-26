# Adjudge — analyze-first triage engine. The core needs no scanner binaries, so the image
# stays small. (Bundling optional scanners for `adjudge scan` is a later, separate image.)
FROM python:3.12-slim

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir -e ".[llm,report]"

ENTRYPOINT ["adjudge"]
CMD ["doctor"]
