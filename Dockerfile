FROM node:22

# Install build dependencies
# python3, make and g++ for native modules already ship with the node:22 image

WORKDIR /home/dvws-node

# Copy package files first for caching
COPY package*.json ./

# Install dependencies
ENV npm_config_nodedir=/usr/local
ENV SCARF_ANALYTICS=false
RUN npm install

# Copy application code
COPY . .

# Build Svelte frontend (outputs directly to ../public via adapter-static config)
RUN cd frontend && npm install && npm run build

# Expose ports
EXPOSE 80 8443

# Start command
CMD node scripts/seed-database.js && npm start
