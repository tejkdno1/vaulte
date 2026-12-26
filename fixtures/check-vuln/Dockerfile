FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --target /deps -r requirements.txt

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --from=build /deps /deps
COPY --chown=65532:65532 app.py /app/app.py
COPY --chown=65532:65532 templates /app/templates
ENV PYTHONPATH=/deps
ENV TODO_DB=/data/todos.db
USER 65532:65532
EXPOSE 8080
CMD ["/app/app.py"]
