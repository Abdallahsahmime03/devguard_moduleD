package net.devguard.scanner.app;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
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
                        "..service.impl..", "..dal.api..", "..dal.jpa..", "..dal.trivy..", "..dal.filestore..", "..dal.http..", "..dal.messaging..")
                .check(classes);
    }

    @Test
    void serviceImplementationDoesNotKnowStorageImplementation() {
        noClasses().that().resideInAPackage("..service.impl..")
                .should().dependOnClassesThat().resideInAnyPackage("..dal.jpa..", "..dal.trivy..", "..dal.filestore..", "..dal.http..", "..dal.messaging..")
                .check(classes);
    }

    @Test
    void sharedContractsDoNotDependOnImplementations() {
        noClasses().that().resideInAnyPackage("..infra..", "..service.api..", "..dal.api..")
                .should().dependOnClassesThat().resideInAnyPackage(
                        "..service.impl..", "..dal.jpa..", "..dal.trivy..", "..dal.filestore..", "..dal.http..", "..dal.messaging..", "..ws.rest..")
                .check(classes);
    }

    @Test
    void adaptersAreOnlyWiredThroughTheApp() {
        // Adapter modules (dal-trivy, dal-messaging) are referenced by the
        // application assembly only; business and contract code never
        // depends on a concrete adapter.
        noClasses().that().resideInAnyPackage("..service.impl..", "..service.api..", "..ws.rest..")
                .should().dependOnClassesThat().resideInAnyPackage("..dal.trivy..", "..dal.filestore..", "..dal.http..", "..dal.messaging..")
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

    @Test
    void eachRepositoryIsUsedOnlyByItsCrudService() {
        // Pyramid 3.3 / 8.2: a repository has exactly one owner, its CRUD service.
        noClasses().that().resideInAPackage("..service.impl..")
                .and().doNotHaveSimpleName("ScanJobCrudService")
                .should().dependOnClassesThat().haveSimpleName("ScanJobRepository")
                .check(classes);
        noClasses().that().resideInAPackage("..service.impl..")
                .and().doNotHaveSimpleName("VulnerabilityCrudService")
                .should().dependOnClassesThat().haveSimpleName("VulnerabilityRepository")
                .check(classes);
    }

    @Test
    void webLayerGoesThroughTheSingleModuleFacade() {
        // Pyramid 8.4: entry points call the module facade, not the internal services.
        noClasses().that().resideInAPackage("..ws.rest..")
                .should().dependOnClassesThat().haveSimpleName("ScanService")
                .orShould().dependOnClassesThat().haveSimpleName("ArchiveScanService")
                .check(classes);
        classes().that().resideInAPackage("..ws.rest..").and().haveSimpleNameEndingWith("Controller")
                .should().dependOnClassesThat().haveSimpleName("ScanModule")
                .check(classes);
    }
}
