FROM node:20-alpine

WORKDIR /app

COPY package.json ./
RUN npm install --production

COPY . .

RUN mkdir -p /app/data

ENV PORT=3000
ENV RAILWAY_VOLUME_MOUNT_PATH=/app/data

EXPOSE 3000

CMD ["node", "server/index.js"]
