FROM nginx:1.30.7-alpine

RUN addgroup -S circleit && adduser -S -u 1001 -G circleit circleit \
    && mkdir -p /var/cache/nginx /var/run \
    && touch /var/run/nginx.pid \
    && chown circleit:circleit /var/run/nginx.pid \
    && chown -R circleit:circleit /var/cache/nginx

COPY ./docker/nginx/nginx.conf /etc/nginx/nginx.conf

USER circleit

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
