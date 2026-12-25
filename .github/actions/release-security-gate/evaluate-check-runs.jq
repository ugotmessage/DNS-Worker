def required_checks:
  [
    {name: "CodeQL", slug: "github-advanced-security"},
    {name: "Analyze JavaScript/TypeScript (javascript-typescript, none)", slug: "github-actions"},
    {name: "Filesystem, secret, and config scan", slug: "github-actions"},
    {name: "Built image scan without docker.sock", slug: "github-actions"},
    {name: "Guard image security scan", slug: "github-actions"},
    {name: "Node security unit checks", slug: "github-actions"},
    {name: "Isolated Docker lab driver", slug: "github-actions"}
  ];

def ignored_self_names:
  [
    "Wait for exact SHA security checks",
    "Require successful security checks for this exact SHA",
    "Release security gate",
    "Build and Publish to npm",
    "Build and Publish Alpha to npm",
    "Build and Publish Canary to npm",
    "Build and Publish Multi-Arch Image to Docker Hub",
    "Build and Publish Alpha to Docker Hub",
    "Build and Publish Canary to Docker Hub",
    "build",
    "deploy"
  ];

def classify($name; $slug):
  [ .[] | select(.name == $name and ((.app.slug // "") == $slug)) ] as $hits
  | if ($hits | length) == 0 then
      {name: $name, slug: $slug, state: "missing"}
    elif ($hits | map(.status) | any(. != "completed")) then
      {name: $name, slug: $slug, state: "pending"}
    else
      ($hits | max_by(.id)) as $latest
      | if $latest.conclusion == "success" then
          {name: $name, slug: $slug, state: "success", id: $latest.id}
        elif $latest.conclusion == null then
          {name: $name, slug: $slug, state: "pending", id: $latest.id}
        else
          {name: $name, slug: $slug, state: "failed", conclusion: $latest.conclusion, id: $latest.id}
        end
    end;

if type != "array" then
  {ok: false, fatal: true, pending: false, reason: "check runs payload is not an array"}
elif any(.[]; ((.head_sha // "") | ascii_downcase) != $sha) then
  {ok: false, fatal: true, pending: false, reason: "check_run head_sha mismatch"}
else
  (required_checks | map(.name)) as $required_names
  | (ignored_self_names) as $ignored
  | [
      required_checks[] as $req
      | classify($req.name; $req.slug)
    ] as $states
  | {
      ok: (all($states[]; .state == "success")),
      fatal: (any($states[]; .state == "failed")),
      pending: (any($states[]; .state == "missing" or .state == "pending")),
      ignored_self_names: $ignored,
      required_names: $required_names,
      states: $states
    }
end
