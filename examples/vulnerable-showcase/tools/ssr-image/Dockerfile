FROM node:24-slim
WORKDIR /app
# NGB128: the token stays readable with `docker history` and `docker inspect`.
ARG NPM_TOKEN
ENV NPM_TOKEN=$NPM_TOKEN
COPY . .
RUN npm ci
CMD ["node", "dist/server/server.mjs"]
