FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0
COPY --chown=65532:65532 hello.py /app/hello.py
USER 65532:65532
EXPOSE 8080
CMD ["/app/hello.py"]
