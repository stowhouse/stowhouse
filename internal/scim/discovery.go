package scim

import "net/http"

// The discovery documents (RFC 7644, section 4): what this server
// supports, which resources it has and their schemas. They say what the
// code does: an attribute listed here is stored and returned, and nothing
// else is.

func (c *call) discoveryMeta(kind, path string) object {
	return object{"resourceType": kind, "location": c.h.base + path}
}

func (c *call) serviceProviderConfig() int {
	return c.write(http.StatusOK, object{
		"schemas":          []string{schemaSPConfig},
		"documentationUri": "https://github.com/stowhouse/stowhouse/blob/main/docs/operations.md",
		"patch":            object{"supported": true},
		"bulk":             object{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           object{"supported": true, "maxResults": maxCount},
		"changePassword":   object{"supported": false},
		"sort":             object{"supported": false},
		"etag":             object{"supported": false},
		"authenticationSchemes": []any{object{
			"type": "oauthbearertoken", "name": "Bearer token",
			"description": "A stowhouse token whose only scope is scim, named by an entry of scim.clients.", "primary": true,
		}},
		"meta": c.discoveryMeta("ServiceProviderConfig", "/ServiceProviderConfig"),
	})
}

func (c *call) resourceTypeDocs() []object {
	return []object{
		{"schemas": []string{schemaResType}, "id": "User", "name": "User", "endpoint": "/Users",
			"description": "A person who signs in through the identity provider", "schema": schemaUser,
			"meta": c.discoveryMeta("ResourceType", "/ResourceTypes/User")},
		{"schemas": []string{schemaResType}, "id": "Group", "name": "Group", "endpoint": "/Groups",
			"description": "A group of users, which role bindings can name", "schema": schemaGroup,
			"meta": c.discoveryMeta("ResourceType", "/ResourceTypes/Group")},
	}
}

func (c *call) listAll(docs []object) int {
	out := make([]any, len(docs))
	for i, d := range docs {
		out[i] = d
	}
	return c.write(http.StatusOK, object{"schemas": []string{messageList}, "totalResults": len(out), "startIndex": 1,
		"itemsPerPage": len(out), "Resources": out})
}

func (c *call) one(docs []object) int {
	for _, d := range docs {
		if d["id"] == c.r.PathValue("id") {
			return c.write(http.StatusOK, d)
		}
	}
	return c.fail(http.StatusNotFound, "", "resource not found")
}

func (c *call) resourceTypes() int { return c.listAll(c.resourceTypeDocs()) }
func (c *call) resourceType() int  { return c.one(c.resourceTypeDocs()) }
func (c *call) schemas() int       { return c.listAll(c.schemaDocs()) }
func (c *call) schema() int        { return c.one(c.schemaDocs()) }

// attribute describes one attribute of a schema.
func attribute(name, typ, description string, required, multi bool, mutability, uniqueness string, sub ...object) object {
	a := object{"name": name, "type": typ, "description": description, "required": required, "multiValued": multi,
		"mutability": mutability, "returned": "default"}
	if typ == "string" || typ == "reference" {
		a["caseExact"] = name == "externalId" || name == "value" || name == "$ref"
		a["uniqueness"] = uniqueness
	}
	if typ == "reference" {
		a["referenceTypes"] = []string{"User"}
	}
	if len(sub) > 0 {
		a["subAttributes"] = sub
	}
	return a
}

func (c *call) schemaDocs() []object {
	const rw, ro, none = "readWrite", "readOnly", "none"
	subject := " This attribute is the subject the person signs in with, and cannot change once the user exists."
	userName, externalID := "", ""
	if c.client.SubjectAttribute == "userName" {
		userName = subject
	} else {
		externalID = subject
	}
	return []object{
		{"schemas": []string{schemaSchema}, "id": schemaUser, "name": "User", "description": "User account",
			"meta": c.discoveryMeta("Schema", "/Schemas/"+schemaUser),
			"attributes": []object{
				attribute("userName", "string", "Unique among the users of the identity provider, without the case of ASCII letters."+userName, true, false, rw, "server"),
				attribute("externalId", "string", "The identifier the client knows the user by; unique among the users of the identity provider."+externalID, false, false, rw, none),
				attribute("name", "complex", "The components of the person's name.", false, false, rw, "",
					attribute("givenName", "string", "The given name.", false, false, rw, none),
					attribute("familyName", "string", "The family name.", false, false, rw, none)),
				attribute("displayName", "string", "The name shown for the person. Without one it is name.formatted, or the given and family name.", false, false, rw, none),
				attribute("emails", "complex", "One email address is kept, for display: the primary one, else the one of type work, else the first.", false, true, rw, "",
					attribute("value", "string", "The address.", false, false, rw, none),
					attribute("type", "string", "Always work.", false, false, ro, none),
					attribute("primary", "boolean", "Always true.", false, false, ro, "")),
				attribute("active", "boolean", "Whether the person may sign in. false disables the user, ends their sessions and revokes their tokens.", false, false, rw, ""),
			}},
		{"schemas": []string{schemaSchema}, "id": schemaGroup, "name": "Group", "description": "Group of users",
			"meta": c.discoveryMeta("Schema", "/Schemas/"+schemaGroup),
			"attributes": []object{
				attribute("displayName", "string", "The group's name; unique among all groups of users.", true, false, rw, "server"),
				attribute("externalId", "string", "The identifier the client knows the group by; unique among all groups of users.", false, false, rw, "server"),
				attribute("members", "complex", "The users in the group: users this client's identity provider has provisioned. No groups.", false, true, rw, "",
					attribute("value", "string", "The id of the user.", true, false, "immutable", none),
					attribute("$ref", "reference", "The URI of the user.", false, false, ro, none),
					attribute("type", "string", "Always User.", false, false, ro, none)),
			}},
	}
}
