# shellcheck shell=bash
# Shared lab CA helpers for XoT/DoQ and KMIP. Sourced by bootstrap, KMIP, rotate.
# Lab-only PEMs; never reuse outside this compose stack.

lab_tls_need_openssl() {
  command -v openssl >/dev/null || {
    echo "openssl required to mint lab TLS material" >&2
    exit 1
  }
}

lab_tls_ca_ok() {
  local tls="$1"
  [[ -f "$tls/ca.crt" && -f "$tls/ca.key" ]] || return 1
  openssl x509 -in "$tls/ca.crt" -noout -ext basicConstraints 2>/dev/null \
    | grep -q 'CA:TRUE' || return 1
  openssl pkey -in "$tls/ca.key" -noout >/dev/null 2>&1
}

lab_tls_signer_ok() {
  local tls="$1"
  [[ -f "$tls/server.crt" && -f "$tls/server.key" && -f "$tls/fullchain.pem" ]] || return 1
  lab_tls_ca_ok "$tls" || return 1
  openssl verify -CAfile "$tls/ca.crt" "$tls/server.crt" >/dev/null 2>&1 || return 1
  openssl x509 -in "$tls/server.crt" -noout -ext basicConstraints 2>/dev/null \
    | grep -q 'CA:FALSE' || return 1
  grep -q 'BEGIN CERTIFICATE' "$tls/fullchain.pem"
}

lab_tls_kmip_ok() {
  local tls="$1" certs="$2"
  [[ -f "$certs/ca.crt" && -f "$certs/server.crt" && -f "$certs/server.key" \
    && -f "$certs/client.crt" && -f "$certs/client.key" ]] || return 1
  lab_tls_ca_ok "$tls" || return 1
  cmp -s "$tls/ca.crt" "$certs/ca.crt" || return 1
  openssl verify -CAfile "$tls/ca.crt" "$certs/server.crt" >/dev/null 2>&1 || return 1
  openssl verify -CAfile "$tls/ca.crt" "$certs/client.crt" >/dev/null 2>&1
}

lab_tls_mint_ca() {
  local tls="$1"
  lab_tls_need_openssl
  mkdir -p "$tls"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/ca.key"
  openssl req -x509 -new -nodes -key "$tls/ca.key" -sha256 -days 3650 \
    -subj "/CN=dwg-lab-ca" -out "$tls/ca.crt" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"
  chmod 644 "$tls/ca.crt"
  chmod 600 "$tls/ca.key"
}

lab_tls_mint_signer() {
  local tls="$1"
  lab_tls_need_openssl
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/server.key"
  openssl req -new -key "$tls/server.key" -subj "/CN=signer" -out "$tls/server.csr"
  cat >"$tls/server.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:signer,DNS:localhost,IP:10.66.0.20,IP:127.0.0.1
EOF
  openssl x509 -req -in "$tls/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$tls/server.crt" -days 3650 -sha256 -extfile "$tls/server.ext"
  cat "$tls/server.crt" "$tls/ca.crt" >"$tls/fullchain.pem"
  rm -f "$tls/server.csr" "$tls/server.ext" "$tls/ca.srl"
  chmod 644 "$tls/server.crt" "$tls/fullchain.pem"
  chmod 600 "$tls/server.key"
}

lab_tls_mint_kmip() {
  local tls="$1" certs="$2"
  lab_tls_need_openssl
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  mkdir -p "$certs"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$certs/server.key"
  openssl req -new -key "$certs/server.key" -subj "/CN=kms" -out "$certs/server.csr"
  cat >"$certs/server.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:kms,DNS:localhost,IP:127.0.0.1,IP:10.66.0.80
EOF
  openssl x509 -req -in "$certs/server.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$certs/server.crt" -days 3650 -sha256 -extfile "$certs/server.ext"

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$certs/client.key"
  openssl req -new -key "$certs/client.key" -subj "/CN=dwg-lab" -out "$certs/client.csr"
  cat >"$certs/client.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EOF
  openssl x509 -req -in "$certs/client.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$certs/client.crt" -days 3650 -sha256 -extfile "$certs/client.ext"

  cp -f "$tls/ca.crt" "$certs/ca.crt"
  rm -f "$certs/ca.key" "$certs"/*.csr "$certs"/*.ext "$tls/ca.srl"
  chmod 644 "$certs/ca.crt" "$certs/server.crt" "$certs/client.crt"
  chmod 600 "$certs/server.key" "$certs/client.key"
}

lab_tls_primary_ok() {
  local tls="$1"
  [[ -f "$tls/primary.crt" && -f "$tls/primary.key" ]] || return 1
  lab_tls_ca_ok "$tls" || return 1
  openssl verify -CAfile "$tls/ca.crt" "$tls/primary.crt" >/dev/null 2>&1
}

lab_tls_xfr_client_ok() {
  local tls="$1"
  [[ -f "$tls/xfr-client.crt" && -f "$tls/xfr-client.key" ]] || return 1
  lab_tls_ca_ok "$tls" || return 1
  openssl verify -CAfile "$tls/ca.crt" "$tls/xfr-client.crt" >/dev/null 2>&1 || return 1
  openssl x509 -in "$tls/xfr-client.crt" -noout -ext subjectAltName 2>/dev/null \
    | grep -q 'DNS:lab-xfr-client'
}

lab_tls_mint_primary() {
  local tls="$1"
  lab_tls_need_openssl
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/primary.key"
  openssl req -new -key "$tls/primary.key" -subj "/CN=primary" -out "$tls/primary.csr"
  cat >"$tls/primary.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:primary,DNS:localhost,IP:10.66.0.10,IP:127.0.0.1
EOF
  openssl x509 -req -in "$tls/primary.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$tls/primary.crt" -days 3650 -sha256 -extfile "$tls/primary.ext"
  rm -f "$tls/primary.csr" "$tls/primary.ext" "$tls/ca.srl"
  # BIND in the primary container must read the leaf; lab-only PEMs.
  chmod 644 "$tls/primary.crt" "$tls/primary.key"
}

lab_tls_mint_xfr_client() {
  local tls="$1"
  lab_tls_need_openssl
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/xfr-client.key"
  openssl req -new -key "$tls/xfr-client.key" -subj "/CN=lab-xfr-client" -out "$tls/xfr-client.csr"
  cat >"$tls/xfr-client.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:lab-xfr-client
EOF
  openssl x509 -req -in "$tls/xfr-client.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$tls/xfr-client.crt" -days 3650 -sha256 -extfile "$tls/xfr-client.ext"
  rm -f "$tls/xfr-client.csr" "$tls/xfr-client.ext" "$tls/ca.srl"
  chmod 644 "$tls/xfr-client.crt"
  chmod 600 "$tls/xfr-client.key"
}

lab_tls_client_ok() {
  local tls="$1" stem="$2" san="$3"
  [[ -f "$tls/${stem}.crt" && -f "$tls/${stem}.key" ]] || return 1
  lab_tls_ca_ok "$tls" || return 1
  openssl verify -CAfile "$tls/ca.crt" "$tls/${stem}.crt" >/dev/null 2>&1 || return 1
  openssl x509 -in "$tls/${stem}.crt" -noout -ext subjectAltName 2>/dev/null \
    | grep -q "DNS:${san}" || return 1
  openssl pkey -in "$tls/${stem}.key" -noout >/dev/null 2>&1
}

lab_tls_mint_client() {
  local tls="$1" stem="$2" cn="$3" san="$4"
  lab_tls_need_openssl
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/${stem}.key"
  openssl req -new -key "$tls/${stem}.key" -subj "/CN=${cn}" -out "$tls/${stem}.csr"
  cat >"$tls/${stem}.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = DNS:${san}
EOF
  openssl x509 -req -in "$tls/${stem}.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
    -CAcreateserial -out "$tls/${stem}.crt" -days 3650 -sha256 -extfile "$tls/${stem}.ext"
  rm -f "$tls/${stem}.csr" "$tls/${stem}.ext" "$tls/ca.srl"
  chmod 644 "$tls/${stem}.crt" "$tls/${stem}.key"
}

lab_tls_ensure_xfr_clients() {
  local tls="$1"
  lab_tls_ca_ok "$tls" || lab_tls_mint_ca "$tls"
  if lab_tls_client_ok "$tls" "xot-client" "distribution-knot-xot"; then
    echo "    keep existing XoT client cert"
  else
    echo "    minting XoT client cert (SAN distribution-knot-xot)"
    lab_tls_mint_client "$tls" "xot-client" "distribution-knot-xot" "distribution-knot-xot"
  fi
  if lab_tls_client_ok "$tls" "doq-client" "distribution-knot-doq"; then
    echo "    keep existing DoQ client cert"
  else
    echo "    minting DoQ client cert (SAN distribution-knot-doq)"
    lab_tls_mint_client "$tls" "doq-client" "distribution-knot-doq" "distribution-knot-doq"
  fi
}

lab_tls_ensure_ca_and_signer() {
  local tls="$1"
  mkdir -p "$tls"
  if lab_tls_signer_ok "$tls"; then
    echo "    keep existing lab CA and signer cert"
  else
    if ! lab_tls_ca_ok "$tls"; then
      echo "    minting lab CA"
      lab_tls_mint_ca "$tls"
    fi
    echo "    minting signer leaf"
    lab_tls_mint_signer "$tls"
  fi
  if lab_tls_primary_ok "$tls"; then
    echo "    keep existing primary XoT cert"
  else
    echo "    minting primary XoT leaf"
    lab_tls_mint_primary "$tls"
  fi
  if lab_tls_xfr_client_ok "$tls"; then
    echo "    keep existing XFR mTLS client cert"
  else
    echo "    minting XFR mTLS client leaf (SAN lab-xfr-client)"
    lab_tls_mint_xfr_client "$tls"
  fi
  lab_tls_ensure_xfr_clients "$tls"
}

lab_tls_ensure_kmip() {
  local tls="$1" certs="$2"
  lab_tls_ensure_ca_and_signer "$tls"
  if lab_tls_kmip_ok "$tls" "$certs"; then
    echo "    keep existing KMIP certs"
    return 0
  fi
  echo "    minting KMIP server + client certs from lab CA"
  lab_tls_mint_kmip "$tls" "$certs"
}

lab_tls_rotate_all() {
  local tls="$1" certs="$2"
  echo "    reminting lab CA, signer leaf, XFR client certs, and KMIP certs"
  lab_tls_mint_ca "$tls"
  lab_tls_mint_signer "$tls"
  lab_tls_mint_primary "$tls"
  lab_tls_mint_xfr_client "$tls"
  lab_tls_mint_client "$tls" "xot-client" "distribution-knot-xot" "distribution-knot-xot"
  lab_tls_mint_client "$tls" "doq-client" "distribution-knot-doq" "distribution-knot-doq"
  lab_tls_mint_kmip "$tls" "$certs"
}
