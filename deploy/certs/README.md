# Company certificate authorities

If your network inspects TLS traffic (for example with Zscaler), image builds fail with
`certificate verify failed` or `x509: certificate signed by unknown authority`.

Put the company root certificate here as a PEM file ending in `.crt`, then build again. Every image
adds it to its trusted list. Certificates in this folder are ignored by Git.

Docker itself also has to trust it to download base images. On RHEL:

```sh
sudo cp company-root.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust && sudo systemctl restart docker
```
