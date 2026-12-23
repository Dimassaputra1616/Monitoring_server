FROM php:8.4-cli-alpine

RUN apk add --no-cache \
    bash \
    curl \
    icu-dev \
    libpq-dev \
    libzip-dev \
    net-snmp-tools \
    oniguruma-dev \
    openldap-dev \
    unzip \
    && docker-php-ext-install \
    bcmath \
    intl \
    ldap \
    mbstring \
    pcntl \
    pdo_pgsql \
    pgsql \
    zip \
    && mkdir -p /etc/openldap \
    && echo "TLS_REQCERT allow" >> /etc/openldap/ldap.conf \
    && { \
        echo 'opcache.enable=1'; \
        echo 'opcache.enable_cli=1'; \
        echo 'opcache.memory_consumption=128'; \
        echo 'opcache.interned_strings_buffer=16'; \
        echo 'opcache.max_accelerated_files=10000'; \
        echo 'opcache.validate_timestamps=0'; \
        echo 'opcache.jit=tracing'; \
        echo 'opcache.jit_buffer_size=64M'; \
    } > /usr/local/etc/php/conf.d/opcache-cli.ini

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/backend

COPY backend/composer.json backend/composer.lock ./
RUN composer install --no-dev --prefer-dist --no-interaction --no-scripts --optimize-autoloader

COPY backend/ ./
COPY agent/ /var/www/agent/

RUN composer dump-autoload --optimize \
    && chown -R www-data:www-data storage bootstrap/cache

EXPOSE 8000

CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000", "--no-reload"]
