FROM node:24-slim AS build
COPY --from=certs / /tmp/certs/
RUN touch /tmp/extra-ca.pem && find /tmp/certs -name '*.crt' -exec cat {} \; > /tmp/extra-ca.pem
ENV NODE_EXTRA_CA_CERTS=/tmp/extra-ca.pem NEXT_TELEMETRY_DISABLED=1
WORKDIR /srv
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:24-slim
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
WORKDIR /srv
COPY --from=build /srv/.next/standalone ./
COPY --from=build /srv/.next/static ./.next/static
USER 1000
EXPOSE 3000
CMD ["node", "server.js"]
