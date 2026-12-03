worker_processes 2;
pid /tmp/ng/nginx.pid;
error_log /tmp/ng/error.log warn;
events { worker_connections 4096; }
http {
  access_log off;
  client_body_temp_path /tmp/ng/body;
  keepalive_timeout 15s;
  keepalive_requests 1000;
  client_max_body_size 50m;
  client_header_timeout 20s;
  server {
    listen 10.9.0.2:443 ssl;
    server_name srv.test;
    ssl_certificate     @CERT@;
    ssl_certificate_key @KEY@;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve @GROUPS@;
    ssl_session_cache off;
    ssl_session_tickets off;
    root @WWW@;
    location /static/ { }
    location = /status { default_type application/json; }
    location = /api/telemetry { return 204; }
    location = /login { return 401 '{"error":"invalid credentials"}'; }
    location = /upload { client_body_buffer_size 1m; return 201; }
  }
}
