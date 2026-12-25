# Packer template to build a self-contained NanoStrike appliance VM image.
#
# Produces a qcow2 (QEMU/KVM/Proxmox/libvirt) from a Debian 12 cloud image, and
# the same definition can target VirtualBox/VMware for an OVA. It provisions
# Docker, copies the project in, builds the images, and enables the systemd
# service so the box runs the control plane on boot.
#
# Build (needs packer + qemu-system-x86 installed on the build host):
#   cd deploy/packer
#   packer init .
#   packer build -var "project_src=../.." nanostrike.pkr.hcl
#
# Output: output-nanostrike/nanostrike.qcow2  (convert to OVA/VMDK with qemu-img if needed)
#
# NOTE: building a VM image requires a virtualization toolchain and several GB of
# disk/network; it is done on an operator build host, not inside the app.

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.0.0"
    }
  }
}

variable "project_src" {
  type        = string
  description = "Path to the NanoStrike project checkout to bake into the image."
  default     = "../.."
}

variable "iso_url" {
  type    = string
  default = "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2"
}

variable "iso_checksum" {
  type    = string
  # Pin to the published checksum for your chosen image before building.
  default = "none"
}

source "qemu" "nanostrike" {
  iso_url          = var.iso_url
  iso_checksum     = var.iso_checksum
  disk_image       = true
  disk_size        = "20G"
  format           = "qcow2"
  accelerator      = "kvm"
  headless         = true
  output_directory = "output-nanostrike"
  vm_name          = "nanostrike.qcow2"
  ssh_username     = "debian"
  ssh_password     = "debian"
  ssh_timeout      = "20m"
  shutdown_command = "sudo shutdown -P now"
}

build {
  sources = ["source.qemu.nanostrike"]

  # 1) Ship the project into the image.
  provisioner "file" {
    source      = "${var.project_src}/"
    destination = "/tmp/nanostrike-src"
  }

  # 2) Install Docker, place the project, build images, enable the service.
  provisioner "shell" {
    inline = [
      "set -eux",
      "sudo mkdir -p /opt/nanostrike",
      "sudo cp -a /tmp/nanostrike-src/. /opt/nanostrike/",
      "curl -fsSL https://get.docker.com | sudo sh",
      "sudo cp /opt/nanostrike/deploy/systemd/nanostrike.service /etc/systemd/system/nanostrike.service",
      "sudo touch /opt/nanostrike/appliance.env && sudo chmod 600 /opt/nanostrike/appliance.env",
      "echo 'NANOSTRIKE_REQUIRE_AUTH=1' | sudo tee /opt/nanostrike/appliance.env",
      "cd /opt/nanostrike && sudo docker compose build arsenal server",
      "sudo systemctl daemon-reload",
      "sudo systemctl enable nanostrike",
    ]
  }
}
