FROM node:20-alpine
WORKDIR /app

# The dependencies are installed from the lockfile, so the image contains
# exactly the versions that were audited and tested (F-09, F-17).
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY . .

ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000

# Run as the unprivileged user that the base image provides.
USER node

CMD ["npm","start"]
