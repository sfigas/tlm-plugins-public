package com.f5bigiprest.automation;

import java.io.IOException;

import com.digicert.tlm.SdkContext;
import com.digicert.tlm.SdkRuntime;

/** Entry point the Sensor launches ({@code java -jar}); the SDK reads the request and calls the plugin. */
public class F5BigIpRestAutomationPluginRunner {

    public static void main(String[] args) throws IOException {
        final SdkRuntime runtime = new SdkRuntime(F5BigIpRestAutomationPluginRunner.class.getPackageName().toLowerCase());
        runtime.execute("F5BigIpRestAutomationPlugin", new SdkContext());
    }
}
