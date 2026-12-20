# Rôle : Administrateur de bases (DBA). Image de l'API, sans secret : tout arrive par l'environnement au lancement.
FROM python:3.12-slim
WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir $(grep -vE "^(pytest|httpx)" requirements.txt) && useradd -r -u 10001 veille
COPY app ./app
COPY cypher ./cypher
USER veille
EXPOSE 8095
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8095"]
