FROM node:20-alpine
WORKDIR /app
COPY package.json .
RUN npm install --silent
COPY . .
RUN npm run build
RUN npm install -g serve --silent
EXPOSE 3000
CMD ["serve", "-s", "dist", "-l", "3000"]
