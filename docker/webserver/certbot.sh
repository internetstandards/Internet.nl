#!/usr/bin/env sh

set -x

# request initial TLS certificates from letsencrypt

if [ $LETSENCRYPT_STAGING != "0" ]; then
  staging="--staging"
fi

if [ ! -z $LETSENCRYPT_EMAIL ]; then
  email="--email=$LETSENCRYPT_EMAIL"
else
  email="--register-unsafely-without-email"
fi

if [ ! -z $CERTBOT_SERVER ]; then
  server="--server=$CERTBOT_SERVER"
fi

if [ ! -z $CERTBOT_PREFERRED_PROFILE ]; then
  preferred_profile="--preferred-profile=$CERTBOT_PREFERRED_PROFILE"
fi

if [ ! -z $CERTBOT_EAB_KID ]; then
  eab_kid="--eab-kid=$CERTBOT_EAB_KID"
fi

if [ ! -z $CERTBOT_EAB_HMAC_KEY ]; then
  eab_hmac_key="--eab-hmac-key=$CERTBOT_EAB_HMAC_KEY"
fi

domain=$INTERNETNL_DOMAINNAME
subdomains="www.$domain,ipv6.$domain"
# adds subdomain and .ipv6 subdomain for each language, eg: nl.example.com, nl.ipv6.example.com
for language in $(echo "$LANGUAGES" | tr ',' ' '); do
  subdomains="$subdomains,$language.$domain,$language.ipv6.$domain"
done

if [ "$ENABLE_BATCH" != True ]; then
  subdomains="$subdomains,conn.$domain"
  # adds connection test subdomains .conn and .conn.ipv6 subdomain for each language, eg:
  # nl.conn.example.com, nl.conn.ipv6.example.com
  for language in $(echo "$LANGUAGES" | tr ',' ' '); do
    subdomains="$subdomains,$language.conn.$domain,$language.conn.ipv6.$domain"
  done
fi
if [ ! -z $REDIRECT_DOMAINS ];then
  subdomains="$subdomains,$REDIRECT_DOMAINS"
fi

# configure the main domain and the subdomains in 2 steps. This makes sure a cert for the main domain is always created
# even if the subdomains are not configured.
configure_letsencrypt() {
  # skip if already configured
  if [ ! -f /etc/letsencrypt/renewal/$domain.conf ]; then

    # move temporary self signed cert out of the way
    mv /etc/letsencrypt/live/$domain /etc/letsencrypt/live/$domain.bak

    # request new certificate for main domain
    /opt/certbot/bin/certbot certonly --webroot \
      -n \
      --webroot-path /var/www/internet.nl \
      --rsa-key-size 3072 \
      --elliptic-curve secp384r1 \
      --agree-tos \
      --force-renewal \
      --post-hook "nginx -s reload" \
      --webroot \
      $staging \
      $email \
      $server \
      $preferred_profile \
      $eab_kid \
      $eab_hmac_key \
      --cert-name $domain \
      -d $domain
    cert_acquired=$?

    if [ $cert_acquired -eq 0 ];then
      # remove temporary self signed cert
      rm -rf /etc/letsencrypt/live/$domain.bak
    else
      # move self signed certificate back
      mv /etc/letsencrypt/live/$domain.bak /etc/letsencrypt/live/$domain
    fi
  fi

  # update certificate with subdomains if domain is configured and subdomains have changed or are not configured yet
  if [ -f /etc/letsencrypt/renewal/$domain.conf ] && [ ! "$(cat /etc/letsencrypt/.subdomains-configured)" = "$subdomains" ]; then
    # request new certificate for subdomains as well, but in a seperate step so we
    # don't fail if they are not properly setup
    /opt/certbot/bin/certbot certonly --webroot \
      -n \
      --webroot-path /var/www/internet.nl \
      --rsa-key-size 3072 \
      --elliptic-curve secp384r1 \
      --agree-tos \
      --force-renewal \
      --post-hook "nginx -s reload" \
      --webroot \
      $staging \
      $email \
      $server \
      $preferred_profile \
      $eab_kid \
      $eab_hmac_key \
      --cert-name $domain \
      -d $domain \
      -d $subdomains \
      --expand
    cert_acquired=$?

    if [ $cert_acquired -eq 0 ];then
      # create file indicating (all new) subdomains are configured
      echo "$subdomains" > "/etc/letsencrypt/.subdomains-configured"
    fi
  fi
}

# delay certificate request in background because nginx needs to be up when starting letsencrypt configuration
(sleep 1m; configure_letsencrypt)&

# Check certificates for renewal and update ARI renewal information at regular interval
# https://github.com/internetstandards/Internet.nl/issues/2084#issuecomment-4740600200
while sleep 3h; do /opt/certbot/bin/certbot renew --post-hook "nginx -s reload"; done&
