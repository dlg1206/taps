FROM python:3.12-alpine3.21 AS threat-actor-db
LABEL maintainer="Derek Garcia <dgarcia2@hawaii.edu>"
LABEL version=2.0.0
LABEL name=threat_db
ENV PATH=$PATH:/home/tab/.local/bin
# create user
RUN adduser -D tab
WORKDIR /home/tab

# Build project
COPY --chown=tab:tab src/ .
USER tab
RUN pip install --user --no-cache-dir -r requirements.txt

# Launch cli
ENTRYPOINT ["python3", "threat_actor_db"]
CMD ["-h"]