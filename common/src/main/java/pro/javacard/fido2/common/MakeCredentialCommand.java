// SPDX-FileCopyrightText: 2022 Martin Paljak <martin@martinpaljak.net>
// SPDX-License-Identifier: AGPL-3.0-or-later

package pro.javacard.fido2.common;

import pro.javacard.fido2.common.enums.CTAP2Command;
import tools.jackson.dataformat.cbor.CBORGenerator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import pro.javacard.fido2.common.enums.MakeCredentialCommandParameter;

public class MakeCredentialCommand {
    byte[] clientDataHash;
    String origin;

    String userName;
    byte[] userId;

    Map<String, Boolean> options = new HashMap<>();

    List<CTAP2Extension> extensions = new ArrayList<>();

    List<Integer> algorithms = new ArrayList<>();

    List<byte[]> excludeList = new ArrayList<>();

    byte[] pinAuth;
    int pinProtocol = -1;

    int enterpriseAttestation = -1;

    public MakeCredentialCommand withClientDataHash(byte[] hash) {
        clientDataHash = hash.clone();
        return this;
    }

    public MakeCredentialCommand withDomainName(String domain) {
        origin = domain;
        return this;
    }

    public MakeCredentialCommand withExclude(byte[] credentialID) {
        excludeList.add(credentialID);
        return this;
    }

    public MakeCredentialCommand withAlgorithm(int algo) {
        algorithms.add(algo);
        return this;
    }

    public MakeCredentialCommand withExtension(CTAP2Extension extension) {
        extensions.add(extension);
        return this;
    }

    public MakeCredentialCommand withUserID(byte[] uid) {
        this.userId = uid.clone();
        return this;
    }

    public MakeCredentialCommand withUserName(String user) {
        this.userName = user;
        return this;
    }

    public MakeCredentialCommand withV1PinAuth(byte[] auth) {
        pinAuth = auth.clone();
        pinProtocol = 1;
        return this;
    }

    public MakeCredentialCommand withPinAuth(byte[] auth) {
        pinAuth = auth.clone();
        return this;
    }

    public MakeCredentialCommand withPinProtocol(int protocol) {
        pinProtocol = protocol;
        return this;
    }

    public MakeCredentialCommand withOption(String option) {
        options.put(option, true);
        return this;
    }

    public MakeCredentialCommand withOption(String option, boolean value) {
        options.put(option, value);
        return this;
    }

    public MakeCredentialCommand withEnterpriseAttestation(int variant) {
        if (!(variant == 1 || variant == 2))
            throw new IllegalArgumentException("enterpriseAttestation must be 1 or 2");
        enterpriseAttestation = variant;
        return this;
    }

    // Build the CBOR structure
    public byte[] build() {
        if (clientDataHash == null || origin == null || userId == null || algorithms.size() == 0)
            throw new IllegalStateException("Mandatory parameter missing");

        ByteArrayOutputStream result = new ByteArrayOutputStream();
        try {
            CBORGenerator generator = (CBORGenerator) CTAP2ProtocolHelpers.cborMapper.createGenerator(result);

            int numElements = 4;
            if (options.size() > 0)
                numElements++;
            if (extensions.size() > 0)
                numElements++;
            if (pinAuth != null)
                numElements++;
            if (pinProtocol != -1)
                numElements++;
            if (excludeList.size() > 0)
                numElements++;
            if (enterpriseAttestation != -1)
                numElements++;

            generator.writeStartObject(null, numElements);

            generator.writePropertyId(MakeCredentialCommandParameter.clientDataHash.value());
            generator.writeBinary(clientDataHash);

            generator.writePropertyId(MakeCredentialCommandParameter.rp.value());
            generator.writeStartObject(null, 2);
            generator.writeName("id");
            generator.writeString(origin);
            generator.writeName("name");
            generator.writeString(origin);
            generator.writeEndObject();

            generator.writePropertyId(MakeCredentialCommandParameter.user.value());
            generator.writeStartObject(null, userName == null ? 1 : 2);
            generator.writeName("id");
            generator.writeBinary(userId);
            if (userName != null) {
                generator.writeName("name");
                generator.writeString(userName);
            }
            generator.writeEndObject();

            generator.writePropertyId(MakeCredentialCommandParameter.pubKeyCredParams.value());
            generator.writeStartArray(null, algorithms.size());
            for (int alg : algorithms) {
                generator.writeStartObject(null, 2);
                generator.writeName("alg");
                generator.writeNumber(alg);
                generator.writeName("type");
                generator.writeString("public-key");
                generator.writeEndObject();
            }
            generator.writeEndArray();

            if (excludeList.size() > 0) {
                generator.writePropertyId(MakeCredentialCommandParameter.excludeList.value());
                generator.writeStartArray(null, excludeList.size());
                for (byte[] credential : excludeList) {
                    generator.writeStartObject(null, 2);
                    generator.writeName("type");
                    generator.writeString("public-key");
                    generator.writeName("id");
                    generator.writeBinary(credential);
                    generator.writeEndObject();
                }
                generator.writeEndArray();
            }

            if (extensions.size() > 0) {
                generator.writePropertyId(MakeCredentialCommandParameter.extensions.value());
                generator.writeStartObject(null, extensions.size());
                for (CTAP2Extension extension : extensions) {
                    extension.serializeMakeCredentialCBOR(generator);
                }
                generator.writeEndObject();
            }

            if (options.size() > 0) {
                generator.writePropertyId(MakeCredentialCommandParameter.options.value());
                generator.writeStartObject(null, options.size());
                for (Map.Entry<String, Boolean> entry : options.entrySet()) {
                    generator.writeName(entry.getKey());
                    generator.writeBoolean(entry.getValue());
                }
                generator.writeEndObject();
            }

            if (pinAuth != null) {
                generator.writePropertyId(MakeCredentialCommandParameter.pinAuth.value());
                generator.writeBinary(pinAuth);
            }
            if (pinProtocol != -1) {
                generator.writePropertyId(MakeCredentialCommandParameter.pinProtocol.value());
                generator.writeNumber(pinProtocol);
            }
            if (enterpriseAttestation != -1) {
                generator.writePropertyId(MakeCredentialCommandParameter.enterpriseAttestation.value());
                generator.writeNumber(enterpriseAttestation);
            }
            generator.writeEndObject();

            generator.close();
            return CTAP2ProtocolHelpers.ctap2command(CTAP2Command.authenticatorMakeCredential, result.toByteArray());
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
