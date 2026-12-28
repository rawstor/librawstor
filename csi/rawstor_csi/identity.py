from .proto import pb, pb_grpc

DRIVER_NAME = "csi.rawstor.io"


class Identity(pb_grpc.IdentityServicer):
    def __init__(self, version):
        self._version = version

    def GetPluginInfo(self, request, context):
        return pb.GetPluginInfoResponse(
            name=DRIVER_NAME, vendor_version=self._version)

    def GetPluginCapabilities(self, request, context):
        service = pb.PluginCapability.Service
        caps = [pb.PluginCapability(service=service(type=t)) for t in (
            service.CONTROLLER_SERVICE,)]
        caps.append(pb.PluginCapability(
            volume_expansion=pb.PluginCapability.VolumeExpansion(
                type=pb.PluginCapability.VolumeExpansion.ONLINE)))
        return pb.GetPluginCapabilitiesResponse(capabilities=caps)

    def Probe(self, request, context):
        return pb.ProbeResponse()
