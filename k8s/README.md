# Moved

Kubernetes manifests live in **`infra/k8s`**. Helm is **`infra/helm/omnivigil`**. NetworkPolicy is in those trees (`infra/k8s/networkpolicy.yaml` and the Helm chart).

This path is not a second cluster config. Do not `kubectl apply -k k8s`.

```bash
kubectl apply -k infra/k8s
helm upgrade --install omnivigil infra/helm/omnivigil --namespace omnivigil --create-namespace
```

See `infra/README.md` and `docs/deployment/kubernetes.md`.
