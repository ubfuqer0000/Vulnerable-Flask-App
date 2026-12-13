FROM python:3.12-slim-bookworm

WORKDIR /apps/

COPY app/ /apps/

RUN python -m pip install --no-cache-dir --only-binary=:all: --upgrade pip==26.3.1 setuptools==84.2.1 \
    && python -m pip install --no-cache-dir --only-binary=:all: -r /apps/requirements.txt

EXPOSE 5050

ENTRYPOINT ["python"]

CMD ["app.py"]