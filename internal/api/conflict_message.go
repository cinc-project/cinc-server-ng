package api

// conflictMessage is erchef's 409 text for creating an object of the collection
// segment under a name already taken (the conflict_message/1 of its resource
// module).
func conflictMessage(segment string) string {
	switch segment {
	case "nodes":
		return "Node already exists"
	case "roles":
		return "Role already exists"
	case "environments":
		return "Environment already exists"
	case "clients":
		return "Client already exists"
	case "groups":
		return "Group already exists"
	}
	return "Object already exists"
}
