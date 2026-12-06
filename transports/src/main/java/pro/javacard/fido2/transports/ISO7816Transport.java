package pro.javacard.fido2.transports;

import pro.javacard.fido2.common.enums.CTAP2Command;
import static pro.javacard.fido2.common.ISO7816.*;

import apdu4j.core.CommandAPDU;
import apdu4j.core.ResponseAPDU;
import tools.jackson.databind.node.ObjectNode;
import org.bouncycastle.util.encoders.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import pro.javacard.fido2.common.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

import static pro.javacard.fido2.common.CTAP2ProtocolHelpers.ctap2;
import static pro.javacard.fido2.common.CTAP2ProtocolHelpers.ctap2command;

public abstract class ISO7816Transport implements CTAP2Transport {

    private static final Logger logger = LoggerFactory.getLogger(ISO7816Transport.class);

    protected TransportMetadata metadata;

    public abstract byte[] transmit(byte[] bytes) throws IOException;

    public abstract String getDeviceName();

    protected boolean extendedMode = true;


    public void setExtendedMode(boolean value) {
        this.extendedMode = value;
    }

    public byte[] select() throws IOException {
        return check(new ResponseAPDU(transmit(CTAP2Commands.select())), SW_OK).getData();
    }

    @Override
    public byte[] transmitCBOR(byte[] cmd) throws IOException {
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        ResponseAPDU response = null;
        if (!extendedMode) {
            // split the command into 255 byte chunks
            List<byte[]> chunks = split(cmd, LC_SHORT);
            for (int i = 0; i < chunks.size(); i++) {
                int cla = i == chunks.size() - 1 ? CLA_PROPRIETARY : CLA_PROPRIETARY_CHAINING;
                CommandAPDU chunkCommand = new CommandAPDU(cla, INS_NFCCTAP_MSG, NONE, NONE, chunks.get(0), LE_SHORT);
                response = new ResponseAPDU(transmit(chunkCommand.getBytes()));
                if (i != chunks.size() - 1)
                    check(response, SW_OK);
            }
        } else {
            // NOTE: we force the command APDU to be with extended semantics by requiring the response to always be 65536 (0x0000 on wire)
            CommandAPDU command = new CommandAPDU(CLA_PROPRIETARY, INS_NFCCTAP_MSG, NONE, NONE, cmd, LE_EXTENDED);
            response = new ResponseAPDU(transmit(command.getBytes()));
        }

        if (extendedMode && response.getSW1() == SW1_BYTES_REMAINING) {
            logger.warn("Chunked response in extended APDU mode");
        }

        if (!extendedMode && response.getData().length > LE_SHORT) {
            logger.warn("Using short APDU mode and got extended APDU response!");
        }

        // Avoid endless loop from bad/broken/buggy card by limited for
        for (int i = 0; i < 20; i++) {
            result.write(response.getData());
            if (response.getSW1() != SW1_BYTES_REMAINING)
                break;
            int le = response.getSW2() == 0 ? LE_SHORT : response.getSW2();
            CommandAPDU more = new CommandAPDU(CLA_PROPRIETARY, INS_GET_RESPONSE, NONE, NONE, le);
            response = new ResponseAPDU(transmit(more.getBytes()));
        }
        // Last response
        check(response, SW_OK);
        return result.toByteArray();
    }

    public ResponseAPDU check(ResponseAPDU apdu, int expected) throws IOException {
        if (apdu.getSW() != expected)
            throw new IOException(String.format("Failed to communicate CBOR over %s: 0x%04X", this.getClass().getSimpleName(), apdu.getSW()));
        return apdu;
    }

    @Override
    public byte[] transmitCTAP1(byte[] cmd) throws IOException {
        return transmit(cmd);
    }

    protected TransportMetadata probe() {
        try {
            // Issue initial SELECT
            byte[] selectResponse = transmit(CTAP2Commands.select());
            ResponseAPDU response = new ResponseAPDU(selectResponse);
            if (response.getSW() != SW_OK) {
                logger.error(String.format("SELECT returned %04X%n", response.getSW()));
                return null;
            }
            String select_response = new String(response.getData(), StandardCharsets.UTF_8);
            EnumSet<CTAPVersion> versions = EnumSet.noneOf(CTAPVersion.class);

            if (select_response.equals("U2F_V2")) {
                versions.add(CTAPVersion.U2F_V2);
            } else if (select_response.equals("FIDO_2_0")) {
                versions.add(CTAPVersion.FIDO_2_0);
            } else {
                return null;
            }

            // Check for FIDO2
            byte[] cmd = ctap2command(CTAP2Command.authenticatorGetInfo, new byte[0]);
            ObjectNode deviceInfo = ctap2(cmd, this);
            deviceInfo.get("versions").forEach(v -> versions.add(CTAPVersion.valueOf(v.asString())));
            logger.info("Found device with support for {}", versions);
            return new DefaultTransportMetadata("1.0.0", getDeviceName(), versions);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static List<byte[]> split(byte[] array, int blockSize) {
        List<byte[]> result = new ArrayList<>();

        int len = array.length;
        int offset = 0;
        int left = len - offset;
        while (left > 0) {
            int currentLen = Math.min(left, blockSize);
            byte[] block = new byte[currentLen];
            System.arraycopy(array, offset, block, 0, currentLen);
            result.add(block);
            left -= currentLen;
            offset += currentLen;
        }
        return result;
    }

    @Override
    final public TransportMetadata getMetadata() {
        return metadata;
    }
}
