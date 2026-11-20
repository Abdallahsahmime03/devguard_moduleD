package net.devguard.scanner.app;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

/**
 * Compile-time enforcement of the Pyramid layer rules for Module D.
 */
class PyramidBoundaryTest {

    private final JavaClasses classes = new ClassFileImporter().importPackages("net.devguard.scanner");

    @Test
    void webLayerUsesOnlyPublishedServiceContract() {
        noClasses().that().resideInAPackage("..ws.rest..")
                .should().dependOnClassesThat().resideInAnyPackage(
                        "..service.impl..", "..dal.api..", "..dal.jpa..", "..dal.trivy..", "..dal.messaging..")
                .check(classes);
    }

    @Test
    void serviceImplementationDoesNotKnowStorageImplementation() {
        noClasses().that().resideInAPackage("..service.impl..")
                .should().dependOnClassesThat().resideInAnyPackage("..dal.jpa..", "..dal.trivy..", "..dal.messaging..")
                .check(classes);
    }

    @Test
    void sharedContractsDoNotDependOnImplementations() {
        noClasses().that().resideInAnyPackage("..infra..", "..service.api..", "..dal.api..")
                .should().dependOnClassesThat().resideInAnyPackage(
                        "..service.impl..", "..dal.jpa..", "..dal.trivy..", "..dal.messaging..", "..ws.rest..")
                .check(classes);
    }

    @Test
    void adaptersAreOnlyWiredThroughTheApp() {
        // Adapter modules (dal-trivy, dal-messaging) are referenced by the
        // application assembly only; business and contract code never
        // depends on a concrete adapter.
        noClasses().that().resideInAnyPackage("..service.impl..", "..service.api..", "..ws.rest..")
                .should().dependOnClassesThat().resideInAnyPackage("..dal.trivy..", "..dal.messaging..")
                .check(classes);
    }

    @Test
    void messagingAdapterDependsOnContractsOnly() {
        // dal-messaging may depend on dal-api and infra, never on the
        // service implementation it hands messages to.
        noClasses().that().resideInAPackage("..dal.messaging..")
                .should().dependOnClassesThat().resideInAnyPackage("..service.impl..", "..dal.jpa..")
                .check(classes);
    }
}
