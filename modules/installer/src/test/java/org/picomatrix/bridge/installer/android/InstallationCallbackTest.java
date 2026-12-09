package org.picomatrix.bridge.installer.android;

import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class InstallationCallbackTest {
    @Test public void recoveredReceiptsExposeExactSystemCodesWithoutPrivateMessages() throws Exception {
        JSONObject receipt=new JSONObject().put("id","job").put("stage","failed").put("package","app.example")
            .put("code","installation_invalid").put("installerStatus",4).put("installerLegacyStatus",-103);
        InstallationStatus status=InstallationJournal.status(receipt);
        assertEquals(Integer.valueOf(4),status.installerStatus);
        assertEquals(Integer.valueOf(-103),status.installerLegacyStatus);
        receipt.remove("installerStatus");receipt.remove("installerLegacyStatus");
        assertNull(InstallationJournal.status(receipt).installerStatus);
        assertNull(new InstallationStatus("job","failed","app.example","installation_invalid").installerLegacyStatus);
    }
    @Test public void installRejectionsKeepSystemCompatibilityAndStorageDistinctFromDamagedPackages() {
        assertEquals("installation_invalid",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_INVALID));
        assertEquals("installation_incompatible",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_INCOMPATIBLE));
        assertEquals("installation_conflict",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_CONFLICT));
        assertEquals("not_enough_storage",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_STORAGE));
        assertEquals("installation_blocked",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_BLOCKED));
        assertEquals("installation_cancelled",MatrixInstaller.failureCode(android.content.pm.PackageInstaller.STATUS_FAILURE_ABORTED));
        assertEquals("installation_failed",MatrixInstaller.failureCode(999));
    }
    @Test public void collidingGenericPackageCannotReplaceAnotherApplication() throws Exception {
        JSONObject installed=new JSONObject().put("originalPackage","example.first").put("appId","first-id");
        assertTrue(MatrixInstaller.sameAdaptedOrigin(installed,"example.first","first-id"));
        assertFalse(MatrixInstaller.sameAdaptedOrigin(installed,"example.second","first-id"));
        assertFalse(MatrixInstaller.sameAdaptedOrigin(installed,"example.first","other-id"));
        assertFalse(MatrixInstaller.sameAdaptedOrigin(new JSONObject(),"example.first","first-id"));
    }
    @Test public void lostConfirmationIsRequestedAgainInsteadOfBlockingNextInstall() {
        assertEquals(MatrixInstaller.Recovery.RECOMMIT,MatrixInstaller.recoveryAction("awaiting_install",true,true));
        assertEquals(MatrixInstaller.Recovery.INTERRUPTED,MatrixInstaller.recoveryAction("preparing",true,false));
        assertEquals(MatrixInstaller.Recovery.INTERRUPTED,MatrixInstaller.recoveryAction("awaiting_install",false,true));
    }
    @Test public void installedPackageMustMatchExpectedVersionAndSigner() throws Exception {
        JSONObject receipt=new JSONObject().put("version",42).put("signerSha256","signer");
        assertFalse(MatrixInstaller.matchesIdentity(receipt,42,"other-signer"));
        assertFalse(MatrixInstaller.matchesIdentity(receipt,41,"signer"));
        assertTrue(MatrixInstaller.matchesIdentity(receipt,42,"signer"));
    }
    @Test public void staleOrUnrelatedSystemResultCannotFinishCurrentInstall() throws Exception {
        JSONObject receipt=new JSONObject().put("sessionId",14).put("stage","awaiting_install");
        assertFalse(MatrixInstaller.acceptCallback(receipt,13));
        assertFalse(MatrixInstaller.acceptCallback(receipt,-1));
        assertTrue(MatrixInstaller.acceptCallback(receipt,14));
    }
    @Test public void repeatedSuccessCannotProvisionAgainOrResurrectCancelledInstall() throws Exception {
        for(String stage:new String[]{"preparing","verifying_install","account_setup","installed","installed_login_required","cancelled","failed"})
            assertFalse(MatrixInstaller.acceptCallback(new JSONObject().put("sessionId",14).put("stage",stage),14));
    }
    @Test public void accountFailureIsStillACompletedInstallation() {
        assertTrue(new InstallationStatus("a","installed_login_required","app.example","open_app_to_sign_in").terminal());
        assertFalse(new InstallationStatus("a","awaiting_install","app.example","confirm_installation").terminal());
    }
    @Test public void originalModeBypassesEveryAdaptationRouteIncludingUnknownProfiles() throws Exception {
        assertFalse(MatrixInstaller.shouldAdapt(MatrixInstaller.Mode.ORIGINAL,null));
        for(var route:org.picomatrix.bridge.adapter.AdapterEngine.Route.values())
            assertFalse(MatrixInstaller.shouldAdapt(MatrixInstaller.Mode.ORIGINAL,route));
    }
    @Test public void adaptedModeRequiresSupportedProfileOrGenericDependency() throws Exception {
        assertTrue(MatrixInstaller.shouldAdapt(MatrixInstaller.Mode.ADAPTED,org.picomatrix.bridge.adapter.AdapterEngine.Route.PROFILE));
        for(var route:new org.picomatrix.bridge.adapter.AdapterEngine.Route[]{org.picomatrix.bridge.adapter.AdapterEngine.Route.PASSTHROUGH,org.picomatrix.bridge.adapter.AdapterEngine.Route.ANALYSIS_REQUIRED})
            assertEquals("adaptation_unavailable",assertThrows(java.io.IOException.class,()->MatrixInstaller.shouldAdapt(MatrixInstaller.Mode.ADAPTED,route)).getMessage());
        assertFalse(MatrixInstaller.shouldAdapt(null,org.picomatrix.bridge.adapter.AdapterEngine.Route.PASSTHROUGH));
        assertThrows(java.io.IOException.class,()->MatrixInstaller.shouldAdapt(null,org.picomatrix.bridge.adapter.AdapterEngine.Route.ANALYSIS_REQUIRED));
    }
    @Test public void originalInstallNeverRequestsAnAccountGrantIncludingRecovery() throws Exception {
        assertFalse(MatrixInstaller.needsGrant(new JSONObject().put("mode","original").put("appId","unexpected-stale-id")));
        assertFalse(MatrixInstaller.needsGrant(new JSONObject().put("mode","adapted")));
        assertTrue(MatrixInstaller.needsGrant(new JSONObject().put("mode","adapted").put("appId","real-app-id")));
        assertTrue(MatrixInstaller.needsGrant(new JSONObject().put("appId","legacy-adapted-id")));
    }

    @Test public void adaptedUpdatesRetainTheirSessionWithoutRequestingAnotherGrant() throws Exception {
        JSONObject installed=new JSONObject().put("mode","adapted").put("appId","real-app-id");
        assertTrue(MatrixInstaller.needsGrant(installed.put("operation","install").put("previousUpdate",0)));
        assertFalse(MatrixInstaller.needsGrant(installed.put("operation","update")));
        assertFalse(MatrixInstaller.needsGrant(installed.put("operation","install").put("previousUpdate",1234)));
        installed.remove("operation");
        assertFalse(MatrixInstaller.needsGrant(installed));
    }

    @Test public void successfulReceiptWaitsForWorkerVerificationAndRejectsDuplicateCallbacks() throws Exception {
        JSONObject receipt=new JSONObject().put("id","job").put("sessionId",14).put("stage","verifying_install");
        assertTrue(MatrixInstaller.acceptVerification(receipt));
        assertFalse(MatrixInstaller.acceptCallback(receipt,14));
        assertFalse(new InstallationStatus("job","verifying_install","app.example","verifying_application").terminal());
        for(String stage:new String[]{"awaiting_install","account_setup","installed","installed_login_required","cancelled","failed"})
            assertFalse(MatrixInstaller.acceptVerification(receipt.put("stage",stage)));
        assertFalse(MatrixInstaller.acceptVerification(null));
    }

}
