# Base image — pinned to the Debian bookworm variant (not a floating `python:3.12`,
# which can move to a newer Debian/glibc on a re-pull). Pinning the base OS keeps the
# runtime reproducible and its glibc fixed. Python 3.12 is supported (security) through
# Oct 2028, a longer runway than 3.11 (Oct 2027). Matches D:\Projects\Drama.
FROM python:3.12-bookworm

ENV PYTHONDONTWRITEBYTECODE 1
ENV PYTHONUNBUFFERED 1

RUN apt update
RUN apt-get install -y cron

WORKDIR /code


RUN pip install --upgrade pip

# hiredis: optional C parser for redis-py (auto-detected when importable) — the
# "full Redis potential" accelerator. Installed here with the other server/runtime
# packages so it ships in the image WITHOUT forcing a full `pipenv lock` re-resolve
# of every dependency; Pipfile/Pipfile.lock stay in sync, so `pipenv install
# --deploy` below does not abort on a hash mismatch.
RUN pip install gunicorn gevent daphne "uvicorn[standard]" hiredis

COPY Pipfile Pipfile.lock ./

RUN pip install -U pipenv

RUN pipenv install --system --deploy --ignore-pipfile


COPY . .

EXPOSE ${PORT:-8000}

CMD pipenv run uvicorn core.asgi:application --host 0.0.0.0 --port ${PORT:-8000} --workers ${UVICORN_WORKERS:-4} --timeout-keep-alive 75