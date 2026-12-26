import json, sys

def load_nodes(path):
    nodes = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except Exception:
                continue
            for key in ("process_exec", "process_exit", "process_kprobe"):
                if key in e:
                    p = e[key].get("process", {})
                    exec_id = p.get("exec_id")
                    if not exec_id:
                        continue
                    node = nodes.setdefault(exec_id, {
                        "binary": p.get("binary"),
                        "arguments": p.get("arguments", ""),
                        "parent_exec_id": p.get("parent_exec_id"),
                        "pod": p.get("pod"),
                        "uid": p.get("uid"),
                        "children": [],
                        "kinds": set(),
                    })
                    node["kinds"].add(key)
                    if p.get("pod"):
                        node["pod"] = p.get("pod")
    # relier les enfants
    for exec_id, n in nodes.items():
        pid = n["parent_exec_id"]
        if pid and pid in nodes:
            nodes[pid]["children"].append(exec_id)
    return nodes

def label(exec_id, n):
    pod = n.get("pod")
    ctx = ""
    if pod:
        img = pod.get("container", {}).get("image", {}).get("name", "?")
        ctx = f"  [ns={pod.get('namespace')} pod={pod.get('name')} image={img}]"
    args = n["arguments"]
    args_disp = f' "{args}"' if args else ""
    return f"{n['binary']}{args_disp}  (uid={n['uid']}){ctx}"

def print_tree(exec_id, nodes, prefix="", seen=None):
    if seen is None:
        seen = set()
    if exec_id in seen:
        return
    seen.add(exec_id)
    n = nodes[exec_id]
    print(prefix + "- " + label(exec_id, n))
    for child in n["children"]:
        print_tree(child, nodes, prefix + "    ", seen)

if __name__ == "__main__":
    path = sys.argv[1]
    nodes = load_nodes(path)
    roots = [eid for eid, n in nodes.items() if not n["parent_exec_id"] or n["parent_exec_id"] not in nodes]
    # on ne garde que les racines qui ont au moins un descendant lié au pod demo, pour ne pas noyer l'arbre de bruit
    def has_demo_descendant(eid, seen=None):
        if seen is None:
            seen = set()
        if eid in seen:
            return False
        seen.add(eid)
        n = nodes[eid]
        if n.get("pod", {}) and n["pod"].get("namespace") == "demo":
            return True
        return any(has_demo_descendant(c, seen) for c in n["children"])
    roots = [r for r in roots if has_demo_descendant(r)]
    for r in roots:
        print_tree(r, nodes)
        print()
