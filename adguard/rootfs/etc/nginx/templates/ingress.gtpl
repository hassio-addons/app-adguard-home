server {
    listen {{ .interface }}:{{ .port }} default_server;

    include /etc/nginx/includes/server_params.conf;
    include /etc/nginx/includes/proxy_params.conf;

    # Home Assistant compresses for the browser, and would unpack this first.
    gzip off;

    location / {
        allow   172.30.32.2;
        deny    all;

        proxy_pass {{ .protocol }}://backend;
        {{ if eq .protocol "https" }}
        error_page 502 = @unencrypted;
        {{ end }}
    }

    {{ if eq .protocol "https" }}
    # AdGuard Home doesn't listen there if it can't use its certificate, or once
    # its encryption is turned off. The user has to get in to change that.
    location @unencrypted {
        allow   172.30.32.2;
        deny    all;

        proxy_pass http://127.0.0.1:45158;
    }
    {{ end }}
}
