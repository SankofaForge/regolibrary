# regal ignore:directory-package-mismatch
package armo_builtins

import rego.v1

deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"
	path := ingress.spec.rules[i].http.paths[j]
	service := object.get(path.backend, "service", {})
	service_name := service.name
	namespace := object.get(ingress.metadata, "namespace", "default")

	not service_exists(service_name, namespace, input)
	not is_alb_action(ingress, service)

	msga := {
		"alertMessage": sprintf("Ingress '%v' backend Service '%v' does not exist in namespace '%v'", [ingress.metadata.name, service_name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": [sprintf("spec.rules[%d].http.paths[%d].backend.service.name", [i, j])],
		"reviewPaths": [sprintf("spec.rules[%d].http.paths[%d].backend.service.name", [i, j])],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"
	service := object.get(ingress.spec, "defaultBackend", {}).service
	service_name := service.name
	namespace := object.get(ingress.metadata, "namespace", "default")

	not service_exists(service_name, namespace, input)
	not is_alb_action(ingress, service)

	msga := {
		"alertMessage": sprintf("Ingress '%v' defaultBackend Service '%v' does not exist in namespace '%v'", [ingress.metadata.name, service_name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": ["spec.defaultBackend.service.name"],
		"reviewPaths": ["spec.defaultBackend.service.name"],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

# A forward action names its Services in the annotation. They must be in the namespace of the Ingress.
deny contains msga if {
	ingress := input[_]
	ingress.kind == "Ingress"
	service := backend_services(ingress)[_]
	is_alb_action(ingress, service)
	annotation := alb_action_annotation(service)
	service_name := forward_service_names(ingress.metadata.annotations[annotation])[_]
	namespace := object.get(ingress.metadata, "namespace", "default")

	not service_exists(service_name, namespace, input)

	path := sprintf("metadata.annotations[%s]", [annotation])
	msga := {
		"alertMessage": sprintf("Ingress '%v' forward action '%v' Service '%v' does not exist in namespace '%v'", [ingress.metadata.name, service.name, service_name, namespace]),
		"packagename": "armo_builtins",
		"failedPaths": [path],
		"reviewPaths": [path],
		"fixPaths": [],
		"alertScore": 4,
		"alertObject": {"k8sApiObjects": [ingress]},
	}
}

backend_services(ingress) := {service | service := ingress.spec.rules[_].http.paths[_].backend.service} |
	{service | service := ingress.spec.defaultBackend.service}

service_exists(name, namespace, resources) if {
	svc := resources[_]
	svc.kind == "Service"
	svc_namespace := object.get(svc.metadata, "namespace", "default")
	svc_namespace == namespace
	svc.metadata.name == name
}

# The AWS Load Balancer Controller reads a backend with the port name "use-annotation" as an action
# (redirect, fixed response, forward) from the annotation of the same name, not as a Service.
is_alb_action(ingress, service) if {
	service.port.name == "use-annotation"
	object.get(ingress.metadata.annotations, alb_action_annotation(service), "") != ""
}

alb_action_annotation(service) := sprintf("alb.ingress.kubernetes.io/actions.%s", [service.name])

# Target groups that only have an ARN or a name are not Kubernetes Services.
forward_service_names(annotation) := {name |
	json.is_valid(annotation)
	action := json.unmarshal(annotation)
	field(action, "type") == "forward"
	target_group := field(field(action, "forwardconfig"), "targetgroups")[_]
	name := field(target_group, "servicename")
	is_string(name)
}

# The controller ignores the case of JSON keys.
field(obj, key) := [value | some k, value in obj; is_string(k); lower(k) == key][0]
