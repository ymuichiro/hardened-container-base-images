# Azure App Service Classic向けamd64。共通ベースは同一ビルドの成果物を継承する。
group "default" {
  targets = ["python", "node"]
}
target "_common" {
  context   = "."
  platforms = ["linux/amd64"]
}
target "base" {
  inherits   = ["_common"]
  dockerfile = "Dockerfile.base"
  target     = "base"
  tags       = ["hardening:base"]
}
# named contextを使うので、共通ベースを事前にレジストリへ登録する必要はない。
target "python" {
  inherits   = ["_common"]
  dockerfile = "Dockerfile.python"
  target     = "python"
  tags       = ["hardening:python"]
  contexts = { "hardened.invalid/base" = "target:base" }
}
target "node" {
  inherits   = ["_common"]
  dockerfile = "Dockerfile.node"
  target     = "node"
  tags       = ["hardening:node"]
  contexts = { "hardened.invalid/base" = "target:base" }
}
