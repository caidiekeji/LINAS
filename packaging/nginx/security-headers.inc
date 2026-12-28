# Shared non-breaking security headers. Include inside locations that define add_header too.
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "same-origin" always;
