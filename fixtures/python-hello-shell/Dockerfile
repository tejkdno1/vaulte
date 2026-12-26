FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
RUN useradd --uid 65532 --create-home --shell /usr/sbin/nologin app
COPY --chown=65532:65532 hello.py /app/hello.py
USER 65532:65532
EXPOSE 8080
CMD ["python3", "/app/hello.py"]
