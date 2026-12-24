# stowhouse client for Go

A client of the [stowhouse](https://github.com/stowhouse/stowhouse) admin API
(`/api/v1`), generated from its OpenAPI document with
[oapi-codegen](https://github.com/oapi-codegen/oapi-codegen).

```go
import stowhouse "github.com/stowhouse/stowhouse/clients/go"

c, err := stowhouse.NewClientWithResponses("https://stowhouse.example.com",
	stowhouse.WithRequestEditorFn(stowhouse.BearerToken(os.Getenv("STOWHOUSE_TOKEN"))))
if err != nil {
	return err
}
res, err := c.GetRepositoryWithResponse(ctx, "npm-internal")
if err != nil {
	return err // no answer
}
if res.JSON200 == nil {
	return fmt.Errorf("stowhouse answered %s: %s", res.Status(), res.Body)
}
repo, err := res.JSON200.AsRepository()
```

The token goes with each request, over plain `http://` too: use an https URL.
There is no timeout but that of `ctx`, or of the client you pass to
`stowhouse.WithHTTPClient(&http.Client{Timeout: 30 * time.Second})`.

A method answers each status in a field of its own and gives an error only
when there was no answer. The YAML of the exports is in `res.Body`.

Installing it, and which server a version goes with:
[docs/api-clients.md](https://github.com/stowhouse/stowhouse/blob/main/docs/api-clients.md).
