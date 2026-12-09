package org.picomatrix.bridge.adapter;

import org.junit.Test;
import static org.junit.Assert.*;
import org.json.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class IntegrityRecipeTest {
    @Test public void aotSupportsDifferentRegistersAndPreservesComparison() throws Exception {
        byte[] cert={1,2,3}, image=new byte[96];int expected=1778352252;
        ByteBuffer words=ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        JSONArray comparisons=new JSONArray();
        for(int i=0;i<3;i++) {
            int at=i*24, reg=9+i;
            words.putInt(at,0x52800000|((expected&65535)<<5)|reg);
            words.putInt(at+8,0x72a00000|(((expected>>>16)&65535)<<5)|reg);
            words.putInt(at+16,0x6b00001f|(reg<<16)|(2<<5));
            comparisons.put(new JSONObject().put("low",at).put("high",at+8).put("compare",at+16)
                .put("expected",expected).put("hash","java"));
        }
        JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("comparisons",comparisons);
        byte[] patched=IntegrityRecipe.aot(image,rule,cert);
        ByteBuffer result=ByteBuffer.wrap(patched).order(ByteOrder.LITTLE_ENDIAN);
        for(int i=0;i<3;i++) {
            int at=i*24,actual=((result.getInt(at)>>>5)&65535)|(((result.getInt(at+8)>>>5)&65535)<<16);
            assertEquals(Arrays.hashCode(cert),actual);
            assertEquals(words.getInt(at+16),result.getInt(at+16));
        }
        words.putInt(16,0x6b00001f|(7<<16)|(2<<5));
        rule.put("sha256",Portable.sha(image));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.aot(image,rule,cert));
    }
    @Test public void actualSignerUpdatesOnlyCheckedOperands() throws Exception {
        byte[] cert={1,2,(byte)200},image=new byte[80];Arrays.fill(image,(byte)0x4a);image[9]=0x20;
        ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN).putInt(10,4567);
        JSONObject patch=new JSONObject().put("offset",10).put("expectedHex",Portable.hex(Arrays.copyOfRange(image,10,14)))
            .put("kind","hash32").put("hash","java").put("subtract",22).put("opcodeOffset",9).put("opcode",0x20);
        JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("patches",new JSONArray().put(patch));
        byte[] result=IntegrityRecipe.assembly(image,rule,cert,new byte[0]);
        assertEquals(Arrays.hashCode(cert)-22,ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN).getInt(10));
        for(int i=0;i<image.length;i++)if(i<10||i>=14)assertEquals(image[i],result[i]);
        assertEquals(4567,ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN).getInt(10));
        patch.put("offset",11);assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,cert,new byte[0]));
    }
    @Test public void changedHashOpcodeAndOverlappingOperandsFailClosed() throws Exception {
        byte[] image={0x20,1,2,3,4};JSONObject patch=new JSONObject().put("offset",1).put("expectedHex","01020304").put("kind","hash32").put("hash","java").put("subtract",0).put("opcodeOffset",0).put("opcode",0x20);
        JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("patches",new JSONArray().put(patch).put(patch));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0]));
        rule.put("patches",new JSONArray().put(patch));patch.put("opcode",0x21);
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0]));
        image[0]=0x21;assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0]));
    }
    @Test public void replacementCertificateCannotRelocateMetadata() throws Exception {
        byte[] image=IntegrityRecipe.userString("ff");JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("patches",new JSONArray().put(new JSONObject().put("offset",0).put("expectedHex",Portable.hex(image)).put("kind","certificate")));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1,2},new byte[0]));
        byte[] result=IntegrityRecipe.assembly(image,rule,new byte[]{0x12},new byte[0]);assertArrayEquals(IntegrityRecipe.userString("12"),result);
    }
    @Test public void packageLengthOperandsUpdateToActualTargetPackageLength() throws Exception {
        byte[] image={0x00,0x1f,22,(byte)0xfe,0x01};
        JSONObject patch=new JSONObject().put("offset",2).put("expectedHex","16")
            .put("kind","packageLength8").put("opcodeOffset",1).put("opcode",0x1f);
        JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("patches",new JSONArray().put(patch));
        byte[] result=IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0],"org.picomatrix.bridge.vd");
        assertArrayEquals(new byte[]{0x00,0x1f,24,(byte)0xfe,0x01},result);
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0],null));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0],"a".repeat(128)));
        image[1]=0x20;rule.put("sha256",Portable.sha(image));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.assembly(image,rule,new byte[]{1},new byte[0],"org.picomatrix.bridge.vd"));

        byte[] wide={0x20,22,0,0,0,(byte)0xfe,0x01};
        JSONObject widePatch=new JSONObject().put("offset",1).put("expectedHex","16000000")
            .put("kind","packageLength32").put("opcodeOffset",0).put("opcode",0x20);
        JSONObject wideRule=new JSONObject().put("sha256",Portable.sha(wide)).put("patches",new JSONArray().put(widePatch));
        byte[] wideResult=IntegrityRecipe.assembly(wide,wideRule,new byte[]{1},new byte[0],"org.picomatrix.bridge.vd");
        assertEquals(24,ByteBuffer.wrap(wideResult).order(ByteOrder.LITTLE_ENDIAN).getInt(1));
    }
    @Test public void patchBytesDisablesAotAndRejectsTamperedOrOverlappingRanges() throws Exception {
        byte[] image={0x7f,'E','L','F',(byte)0xbb,0,0,0,'A','B','C','D'};
        JSONArray patches=new JSONArray()
            .put(new JSONObject().put("offset",4).put("expectedHex","bb000000").put("replacementHex","00000000"))
            .put(new JSONObject().put("offset",8).put("expectedHex","41424344").put("replacementHex","30303030"));
        JSONObject rule=new JSONObject().put("sha256",Portable.sha(image)).put("patches",patches);
        byte[] patched=IntegrityRecipe.patchBytes(image,rule);
        assertArrayEquals(new byte[]{0x7f,'E','L','F',0,0,0,0,'0','0','0','0'},patched);
        patches.put(new JSONObject().put("offset",10).put("expectedHex","4344").put("replacementHex","3131"));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.patchBytes(image,rule));
        patches.remove(2);
        patches.getJSONObject(0).put("expectedHex","bc000000");
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.patchBytes(image,rule));
    }
    @Test public void javaAndX509HashAlgorithmsRemainDistinct() throws Exception {
        byte[] cert="certificate".getBytes(StandardCharsets.UTF_8);
        assertEquals(Arrays.hashCode(cert),IntegrityRecipe.signerHash(cert,"java"));
        assertEquals(ByteBuffer.wrap(java.security.MessageDigest.getInstance("SHA-1").digest(cert)).getInt(),IntegrityRecipe.signerHash(cert,"x509"));
        assertThrows(IllegalArgumentException.class,()->IntegrityRecipe.signerHash(cert,"unknown"));
    }
}
