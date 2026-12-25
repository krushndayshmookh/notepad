#!/usr/bin/env bash
# Build, push to the in-cluster registry, apply k8s/, wait for the rollout.
# Run on the k3s node, from anywhere in the repo.
#
#   scripts/deploy.sh [TAG]
#
# TAG default: git short sha (plus -dirty-<timestamp> if the tree has uncommitted
# changes), or a UTC timestamp outside a git repo.
# Env overrides: REGISTRY (localhost:30500), KUBECTL (kubectl), DOCKER_BUILD_ARGS (extra
# `docker build` flags, e.g. DOCKER_BUILD_ARGS=--network=host when build containers
# cannot resolve DNS). NAMESPACE is fixed: notepad.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

REGISTRY="${REGISTRY:-localhost:30500}"
KUBECTL="${KUBECTL:-kubectl}"
NS=notepad
APP=notepad
SECRET=notepad-env
ENV_FILE=secrets/notepad.env
# Keys that must have a value in ${ENV_FILE}. Empty: the app needs no secret.
REQUIRED_KEYS=(DATABASE_URL NOTEPAD_PASSWORD)

die() { echo "deploy: $*" >&2; exit 1; }

command -v docker >/dev/null || die "docker not found"
command -v "${KUBECTL%% *}" >/dev/null || die "${KUBECTL%% *} not found (set KUBECTL, e.g. KUBECTL='sudo k3s kubectl')"

if [[ $# -ge 1 && -n "$1" ]]; then
  TAG="$1"
elif git rev-parse --is-inside-work-tree >/dev/null 2>&1 && git rev-parse --verify -q HEAD >/dev/null; then
  TAG="$(git rev-parse --short HEAD)"
  if [[ -n "$(git status --porcelain)" ]]; then
    TAG="${TAG}-dirty-$(date -u +%Y%m%d%H%M%S)"
  fi
else
  TAG="$(date -u +%Y%m%d%H%M%S)"
fi
[[ "$TAG" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || die "invalid image tag: $TAG"

IMAGE="${REGISTRY}/${APP}:${TAG}"

# Namespace first, so the secret check below is meaningful on a first deploy.
$KUBECTL apply -f k8s/namespace.yaml
SECRET_HASH="none"
if [[ ${#REQUIRED_KEYS[@]} -gt 0 ]]; then
  if [[ -f "$ENV_FILE" ]]; then
    for key in "${REQUIRED_KEYS[@]}"; do
      grep -q "^${key}=." "$ENV_FILE" || die "${ENV_FILE} has no value for ${key}"
    done
    if grep -Eq 'CHANGE_ME|USER:PASSWORD' "$ENV_FILE"; then die "${ENV_FILE} still has placeholder values"; fi
    echo "==> secret ${NS}/${SECRET} from ${ENV_FILE}"
    $KUBECTL -n "$NS" create secret generic "$SECRET" --from-env-file="$ENV_FILE" \
      --dry-run=client -o yaml | $KUBECTL apply -f -
    SECRET_HASH="$(sha256sum "$ENV_FILE" | cut -c1-16)"
  else
    $KUBECTL -n "$NS" get secret "$SECRET" >/dev/null 2>&1 \
      || die "secret ${NS}/${SECRET} is missing. Create ${ENV_FILE} from ${ENV_FILE}.example first."
  fi
fi

echo "==> build ${IMAGE}"
# shellcheck disable=SC2086
docker build ${DOCKER_BUILD_ARGS:-} -t "$IMAGE" .

echo "==> push ${IMAGE}"
docker push "$IMAGE"

echo "==> apply k8s/ with image ${IMAGE}"
rendered="$($KUBECTL kustomize k8s)"
grep -q 'IMAGE_PLACEHOLDER' <<<"$rendered" || die "no IMAGE_PLACEHOLDER found in the rendered manifests"
sed -E -e "s#IMAGE_PLACEHOLDER#${IMAGE}#" \
       -e "s#^([[:space:]]*${APP}/secret-hash:[[:space:]]*).*#\1\"${SECRET_HASH}\"#" <<<"$rendered" \
  | $KUBECTL apply -f -

echo "==> rollout"
$KUBECTL -n "$NS" rollout status "deployment/${APP}" --timeout=180s
$KUBECTL -n "$NS" get deploy,pod,svc,ingress -l "app=${APP}" -o wide
