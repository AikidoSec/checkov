resource "aws_lb_listener" "compare" {
  for_each = toset(["8443", "80", "443"])

  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/example/0123456789abcdef"
  protocol          = each.value == "443" ? "TLS" : "TCP"
  ssl_policy        = each.value == "443" ? "ELBSecurityPolicy-TLS13-1-2-2021-06" : null
  port              = each.value
}

resource "aws_lb_listener" "contains" {
  for_each = toset(["8443", "80", "443"])

  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/example/0123456789abcdef"
  protocol          = contains(["443", "8443"], each.value) ? "TLS" : "TCP"
  ssl_policy        = contains(["443", "8443"], each.value) ? "ELBSecurityPolicy-TLS13-1-2-2021-06" : null
  port              = each.value
}

resource "aws_security_group_rule" "mysql" {
  for_each = toset(["10.0.0.0/8", "0.0.0.0/0"])

  type              = "ingress"
  security_group_id = "sg-0123456789abcdef0"
  protocol          = "tcp"
  from_port         = 3306
  to_port           = 3306
  cidr_blocks       = [each.value]
}
