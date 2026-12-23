# Base image
FROM python:3.11

ENV PYTHONDONTWRITEBYTECODE 1
ENV PYTHONUNBUFFERED 1

RUN apt update
RUN apt-get install -y cron

WORKDIR /code


RUN pip install --upgrade pip

RUN pip install gunicorn gevent daphne "uvicorn[standard]"

COPY Pipfile Pipfile.lock ./

RUN pip install -U pipenv

RUN pipenv install --system --deploy --ignore-pipfile


COPY . .

EXPOSE ${PORT:-8000}

CMD pipenv run uvicorn core.asgi:application --host 0.0.0.0 --port ${PORT:-8000} --workers ${UVICORN_WORKERS:-4} --timeout-keep-alive 75