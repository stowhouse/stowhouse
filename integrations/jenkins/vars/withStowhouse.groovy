// Runs its body with the package clients signed in to stowhouse by the
// build's OIDC token, with no stored secret:
//
//   withStowhouse(url: 'https://stowhouse.example.com', credentialsId: 'stowhouse', npm: 'npm-all npm-internal') {
//     sh 'npm ci && npm publish --registry "$STOWHOUSE_URL/repository/npm-internal/"'
//   }
//
// credentialsId is an "OpenID Connect id token" of the OpenID Connect
// Provider plugin. npm, pypi, go, cargo, maven and oci are as in the GitHub
// action. The step needs a Unix agent with sh and mktemp. See docs/ci.md.
//
// The plugin's token is used as it is, not exchanged: it lives an hour by
// default, and withCredentials masks it, which it could not do for a token
// the build received some other way.
def call(Map config, Closure body) {
    for (key in config.keySet()) {
        if (!(key in ['url', 'credentialsId', 'npm', 'pypi', 'go', 'cargo', 'maven', 'oci'])) {
            error "withStowhouse: unknown parameter ${key}"
        }
    }
    if (!config.url || !config.credentialsId) {
        error 'withStowhouse: url and credentialsId are required'
    }

    // WORKSPACE_TMP is beside the workspace, so nothing archives it.
    String tmp = sh(label: 'Create a private directory', returnStdout: true,
        script: 'umask 077 && mkdir -p "$WORKSPACE_TMP" && mktemp -d "$WORKSPACE_TMP/stowhouse.XXXXXX"').trim()
    try {
        writeFile file: "${tmp}/setup.sh", text: libraryResource('stowhouse/setup.sh')
        // The body runs inside this binding, which is what masks the token
        // that the files hold.
        withCredentials([string(credentialsId: config.credentialsId, variable: 'STOWHOUSE_ID_TOKEN')]) {
            // Parameters reach the shell only as environment variables.
            withEnv([
                "STOWHOUSE_SETUP=${tmp}/setup.sh",
                "STOWHOUSE_DIR=${tmp}/config",
                'STOWHOUSE_EXCHANGE=false',
                "STOWHOUSE_URL=${config.url}",
                "STOWHOUSE_NPM=${config.npm ?: ''}",
                "STOWHOUSE_PYPI=${config.pypi ?: ''}",
                "STOWHOUSE_GO=${config.go ?: ''}",
                "STOWHOUSE_CARGO=${config.cargo ?: ''}",
                "STOWHOUSE_MAVEN=${config.maven ?: ''}",
                "STOWHOUSE_OCI=${config.oci ? 'true' : 'false'}",
            ]) {
                sh label: 'Configure the clients for stowhouse', script: 'sh "$STOWHOUSE_SETUP"'
            }
            def settings = readFile("${tmp}/config/env").tokenize('\n')
            // Bound, not read from the file: the pipeline's own state, which
            // Jenkins saves, never holds the token.
            def bindings = []
            for (name in readFile("${tmp}/config/token-env").tokenize('\n')) {
                bindings << string(credentialsId: config.credentialsId, variable: name)
            }
            withCredentials(bindings) {
                withEnv(settings) {
                    body()
                }
            }
        }
    } finally {
        withEnv(["STOWHOUSE_SETUP_DIR=${tmp}"]) {
            sh label: 'Remove the stowhouse configuration', script: 'rm -rf -- "$STOWHOUSE_SETUP_DIR"'
        }
    }
}
