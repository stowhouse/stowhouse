package e2e;

import org.apache.maven.plugin.AbstractMojo;

/**
 * The one goal of the plugin TestMavenHostedPlugin deploys. HelloMojo.class
 * beside this file is its compiled form, checked in so that the test needs
 * no javac:
 *
 *   javac --release 8 -cp "$MAVEN_HOME/lib/maven-plugin-api-3.9.11.jar" -d . e2e/HelloMojo.java
 */
public class HelloMojo extends AbstractMojo {
    public void execute() {
        getLog().info("stowhouse-e2e: hello from the hosted plugin");
    }
}
